//! The Python 3.10 string behaviours the port has to reproduce byte for byte, and nothing else.
//!
//! Every function names the Python it stands for. The Unicode facts come from `unicode_tables` (measured from the
//! frozen interpreter), never from Rust's own tables, which are a different Unicode version.

use crate::standin;
use crate::unicode_tables as t;

fn in_ranges(table: &[(u32, u32)], c: u32) -> bool {
    table
        .binary_search_by(|&(lo, hi)| {
            if c < lo {
                std::cmp::Ordering::Greater
            } else if c > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn lookup_str(table: &'static [(u32, &'static str)], c: char) -> Option<&'static str> {
    table.binary_search_by_key(&(c as u32), |&(k, _)| k).ok().map(|i| table[i].1)
}

/// `chr(c).isprintable()`.
#[must_use]
pub fn is_printable(c: char) -> bool {
    !in_ranges(t::NONPRINTABLE, c as u32)
}

/// `s.isprintable()` (true for the empty string).
#[must_use]
pub fn str_is_printable(s: &str) -> bool {
    s.chars().all(is_printable)
}

/// `chr(c).isspace()`: what `str.split()` splits on and `re`'s `\s` matches.
#[must_use]
pub fn is_space(c: char) -> bool {
    in_ranges(t::SPACE, c as u32)
}

/// `chr(c).isalnum()`.
#[must_use]
pub fn is_alnum(c: char) -> bool {
    in_ranges(t::ALNUM, c as u32)
}

/// `re`'s `\w` for a `str` pattern: alphanumeric or an underscore.
#[must_use]
pub fn is_word(c: char) -> bool {
    c == '_' || is_alnum(c)
}

/// `chr(c).isdecimal()`: `re`'s `\d`.
#[must_use]
pub fn is_decimal(c: char) -> bool {
    in_ranges(t::DECIMAL, c as u32)
}

/// The decimal digit value of `c` (`unicodedata.decimal`), when it is one.
#[must_use]
pub fn decimal_value(c: char) -> Option<u32> {
    let cp = c as u32;
    t::DECIMAL_ZEROS.iter().rev().find(|&&z| z <= cp && cp < z + 10).map(|&z| cp - z)
}

/// `_sre.unicode_tolower(c)`: the simple lowercase `re` compares case-insensitively.
#[must_use]
pub fn sre_lower(c: char) -> char {
    match t::SRE_LOWER.binary_search_by_key(&(c as u32), |&(k, _)| k) {
        Ok(i) => char::from_u32(t::SRE_LOWER[i].1).unwrap_or(c),
        Err(_) => c,
    }
}

/// `_sre.unicode_iscased(c)`.
#[must_use]
pub fn sre_is_cased(c: char) -> bool {
    in_ranges(t::SRE_ISCASED, c as u32)
}

/// The extra characters `re` treats as the same letter as a character whose lowercase is `lo`.
#[must_use]
pub fn sre_fixes(lo: char) -> &'static [u32] {
    match t::FIXES.binary_search_by_key(&(lo as u32), |&(k, _)| k) {
        Ok(i) => t::FIXES[i].1,
        Err(_) => &[],
    }
}

fn is_cased_for_sigma(c: char) -> bool {
    in_ranges(t::CASED_NOT_IGNORABLE, c as u32)
}

fn is_case_ignorable(c: char) -> bool {
    in_ranges(t::CASE_IGNORABLE, c as u32)
}

/// CPython's `handle_capital_sigma`: U+03A3 is `ς` at the end of a word (a cased letter before it, skipping
/// case-ignorable characters, and none after it) and `σ` otherwise.
fn final_sigma(chars: &[char], i: usize) -> bool {
    let mut before = None;
    for &c in chars[..i].iter().rev() {
        if !is_case_ignorable(c) {
            before = Some(c);
            break;
        }
    }
    if !before.is_some_and(is_cased_for_sigma) {
        return false;
    }
    for &c in &chars[i + 1..] {
        if !is_case_ignorable(c) {
            return !is_cased_for_sigma(c);
        }
    }
    true
}

/// `s.lower()`: the full mapping (`İ` is two characters) with the final-sigma context rule.
#[must_use]
pub fn lower(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '\u{3A3}' {
            out.push(if final_sigma(&chars, i) { '\u{3C2}' } else { '\u{3C3}' });
        } else if let Some(m) = lookup_str(t::LOWER_FULL, c) {
            out.push_str(m);
        } else {
            out.push(c);
        }
    }
    out
}

/// `s.upper()`: the full mapping (`ß` is `SS`).
#[must_use]
pub fn upper(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match lookup_str(t::UPPER_FULL, c) {
            Some(m) => out.push_str(m),
            None => out.push(c),
        }
    }
    out
}

/// `s.casefold()`.
#[must_use]
pub fn casefold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match lookup_str(t::CASEFOLD_FULL, c) {
            Some(m) => out.push_str(m),
            None => out.push(c),
        }
    }
    out
}

/// `" ".join(s.split())`: runs of whitespace (Python's idea of it) become one space, the edges go.
#[must_use]
pub fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending = false;
    for c in s.chars() {
        if is_space(c) {
            pending = !out.is_empty();
        } else {
            if pending {
                out.push(' ');
                pending = false;
            }
            out.push(c);
        }
    }
    out
}

/// The char count Python calls `len(s)`.
#[must_use]
pub fn len(s: &str) -> usize {
    s.chars().count()
}

// ------------------------------------------------------------------------------------------------ reprs

fn push_escape(out: &mut String, c: char) {
    let cp = c as u32;
    if cp < 0x100 {
        out.push_str(&format!("\\x{cp:02x}"));
    } else if cp < 0x10000 {
        out.push_str(&format!("\\u{cp:04x}"));
    } else {
        out.push_str(&format!("\\U{cp:08x}"));
    }
}

/// The body of `repr(s)` (without its quotes) and the quote `repr` chose. `ascii_only` is `ascii(s)`.
fn repr_body(s: &str, ascii_only: bool) -> (String, char) {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        if c == quote || c == '\\' {
            out.push('\\');
            out.push(c);
        } else if c == '\t' {
            out.push_str("\\t");
        } else if c == '\n' {
            out.push_str("\\n");
        } else if c == '\r' {
            out.push_str("\\r");
        } else if (c as u32) < 0x20 || c as u32 == 0x7F {
            push_escape(&mut out, c);
        } else if (c as u32) < 0x7F {
            out.push(c);
        } else if !ascii_only && is_printable(c) {
            out.push(c);
        } else {
            push_escape(&mut out, c);
        }
    }
    (out, quote)
}

/// `repr(s)`.
#[must_use]
pub fn str_repr(s: &str) -> String {
    let (body, q) = repr_body(s, false);
    format!("{q}{body}{q}")
}

/// `repr(s)` for text that may hold the stand-in of a lone surrogate ([`crate::standin`]): a stand-in pair is the surrogate it stands for, spelled the way the Python's `repr` spells
/// one (`'\udcff'`), and a doubled marker is the one real U+10FFFF (which `repr` spells `\U0010ffff`). Quote choice and the escape of the chosen quote read the characters
/// the Python's string holds, so a stand-in counts as neither quote. For text with no marker this is [`str_repr`]. Call it only on text whose real U+10FFFF was doubled when
/// it came in (an `os.fsdecode` of an argument, [`crate::standin`]): on any other text a real marker followed by a plane-15 character would be read as a surrogate.
#[must_use]
pub fn str_repr_standin(s: &str) -> String {
    if !standin::has_marker(s) {
        return str_repr(s);
    }
    let units = standin::units(s);
    let quote = {
        let has = |q: char| units.iter().any(|u| *u == standin::Unit::Char(q));
        if has('\'') && !has('"') { '"' } else { '\'' }
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for u in units {
        match u {
            standin::Unit::Surrogate(cp) => out.push_str(&format!("\\u{cp:04x}")),
            standin::Unit::Char(c) if c == quote || c == '\\' => {
                out.push('\\');
                out.push(c);
            }
            standin::Unit::Char(c) => out.push_str(&str_repr_inner(&c.to_string())),
        }
    }
    out.push(quote);
    out
}

/// `repr(s)[1:-1]`.
#[must_use]
pub fn str_repr_inner(s: &str) -> String {
    repr_body(s, false).0
}

/// `ascii(s)[1:-1]`.
#[must_use]
pub fn ascii_inner(s: &str) -> String {
    repr_body(s, true).0
}

/// `s.encode("unicode_escape").decode("ascii")`.
#[must_use]
pub fn unicode_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            ' '..='~' => out.push(c),
            _ => push_escape(&mut out, c),
        }
    }
    out
}

fn push_u16_escape(out: &mut String, unit: u32) {
    out.push_str(&format!("\\u{unit:04x}"));
}

/// `json.dumps(s)[1:-1]` (`ensure_ascii=True`) or, with `ensure_ascii` false, `json.dumps(s, ensure_ascii=False)[1:-1]`.
#[must_use]
pub fn json_inner(s: &str, ensure_ascii: bool) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => push_u16_escape(&mut out, c as u32),
            ' '..='~' => out.push(c),
            c if !ensure_ascii => out.push(c),
            c => {
                let cp = c as u32;
                if cp < 0x10000 {
                    push_u16_escape(&mut out, cp);
                } else {
                    let v = cp - 0x10000;
                    push_u16_escape(&mut out, 0xD800 | (v >> 10));
                    push_u16_escape(&mut out, 0xDC00 | (v & 0x3FF));
                }
            }
        }
    }
    out
}

/// `urllib.parse.quote(s, safe=safe)`: UTF-8 bytes, `%XX` (upper-case) for everything outside `[A-Za-z0-9_.~-]` and `safe`.
#[must_use]
pub fn quote(s: &str, safe: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~') || (b < 0x80 && safe.as_bytes().contains(&b)) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `urllib.parse.quote_plus(s)`.
#[must_use]
pub fn quote_plus(s: &str) -> String {
    quote(s, " ").replace(' ', "+")
}

/// `html.escape(s, quote=quote)`.
#[must_use]
pub fn html_escape(s: &str, quote: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote => out.push_str("&quot;"),
            '\'' if quote => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// `urllib.parse.unquote(s)` (UTF-8, `errors="replace"`): the ASCII runs are percent-decoded and decoded as UTF-8,
/// everything else passes through.
#[must_use]
pub fn unquote(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    for c in s.chars() {
        if c.is_ascii() {
            run.push(c);
        } else {
            out.push_str(&unquote_ascii_run(&run));
            run.clear();
            out.push(c);
        }
    }
    out.push_str(&unquote_ascii_run(&run));
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unquote_ascii_run(run: &str) -> String {
    let bytes = run.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(h), Some(l)) = (bytes.get(i + 1).copied().and_then(hex_val), bytes.get(i + 2).copied().and_then(hex_val)) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `urllib.parse.unquote_plus(s)`.
#[must_use]
pub fn unquote_plus(s: &str) -> String {
    unquote(&s.replace('+', " "))
}

// ------------------------------------------------------------------------------------------ float text

/// `repr(f)` for a float: the shortest text that reads back as `f`, laid out the way CPython does.
#[must_use]
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f < 0.0 { "-inf".to_string() } else { "inf".to_string() };
    }
    let sign = if f.is_sign_negative() { "-" } else { "" };
    let mut sci = format!("{:e}", f.abs());
    // Two spellings of the same length can both read back as `f` and lie exactly as close to it (the value is a
    // tie at the last digit): Rust's shortest form rounds that digit up, Python's `repr` rounds it half to even
    // (`1876853080774319.25` is `...319.2` there). Rust's exact formatting rounds half to even, so when it
    // gives another spelling of the same length that still reads back as `f`, that is Python's.
    let shortest_digits = sci.split_once('e').map_or(0, |(m, _)| m.chars().filter(char::is_ascii_digit).count());
    if shortest_digits > 1 {
        let exact = format!("{:.*e}", shortest_digits - 1, f.abs());
        if exact != sci && exact.parse::<f64>().ok() == Some(f.abs()) {
            sci = exact;
        }
    }
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let n = digits.len() as i32;
    let decpt = exp + 1;
    let body = if decpt <= -4 || decpt > 16 {
        let mut s = String::new();
        s.push_str(&digits[..1]);
        if n > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        s.push_str(&format!("e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs()));
        s
    } else if decpt <= 0 {
        format!("0.{}{}", "0".repeat((-decpt) as usize), digits)
    } else if decpt >= n {
        format!("{}{}.0", digits, "0".repeat((decpt - n) as usize))
    } else {
        format!("{}.{}", &digits[..decpt as usize], &digits[decpt as usize..])
    };
    format!("{sign}{body}")
}

fn is_py_ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// `float(s)` for a `str`: `None` where Python raises `ValueError`. Reproduces what CPython does BEFORE the number
/// is read: non-ASCII decimal digits become ASCII digits, non-ASCII whitespace becomes a space, any other
/// non-ASCII character is an error, the ASCII whitespace at both ends goes, an underscore is allowed only between
/// two digits, and the text is `inf`, `infinity` or `nan` in any case or a plain decimal.
#[must_use]
pub fn float_from_str(s: &str) -> Option<f64> {
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        if cp < 127 {
            mapped.push(c);
        } else if is_space(c) {
            mapped.push(' ');
        } else if let Some(v) = decimal_value(c) {
            mapped.push(char::from(b'0' + v as u8));
        } else {
            return None;
        }
    }
    if mapped.contains('\0') {
        return None;
    }
    let trimmed = mapped.trim_matches(is_py_ascii_space);
    if trimmed.is_empty() {
        return None;
    }
    let cleaned = if trimmed.contains('_') {
        let mut out = String::with_capacity(trimmed.len());
        let mut prev = '\0';
        for c in trimmed.chars() {
            if c == '_' {
                if !prev.is_ascii_digit() {
                    return None;
                }
            } else {
                out.push(c);
                if prev == '_' && !c.is_ascii_digit() {
                    return None;
                }
            }
            prev = c;
        }
        if prev == '_' {
            return None;
        }
        out
    } else {
        trimmed.to_string()
    };
    parse_decimal_or_special(&cleaned)
}

/// The grammar of `PyOS_string_to_double`: an optional sign, then `inf`/`infinity`/`nan` (any case) or digits with an
/// optional point and exponent. Nothing else reaches `str::parse`, so Rust's own extras cannot widen what is accepted.
fn parse_decimal_or_special(s: &str) -> Option<f64> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let lowered = body.to_ascii_lowercase();
    if lowered == "inf" || lowered == "infinity" || lowered == "nan" {
        return s.parse::<f64>().ok();
    }
    let b = body.as_bytes();
    let mut i = 0;
    let mut int_digits = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        int_digits += 1;
    }
    let mut frac_digits = 0;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            frac_digits += 1;
        }
    }
    if int_digits + frac_digits == 0 {
        return None;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let mut exp_digits = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            exp_digits += 1;
        }
        if exp_digits == 0 {
            return None;
        }
    }
    if i != b.len() {
        return None;
    }
    s.parse::<f64>().ok()
}

#[cfg(test)]
mod standin_repr_tests {
    use super::*;

    fn stand(cp: u32) -> String {
        let mut s = String::new();
        standin::push(&mut s, cp);
        s
    }

    #[test]
    fn a_lone_surrogate_is_spelled_as_the_pythons_repr_spells_it() {
        assert_eq!(str_repr_standin(&stand(0xDCFF)), "'\\udcff'");
        assert_eq!(str_repr_standin(&format!("f{}x", stand(0xD800))), "'f\\ud800x'");
        assert_eq!(str_repr_standin(&format!("{}{}", stand(0xDC80), stand(0xDCFF))), "'\\udc80\\udcff'");
    }

    #[test]
    fn text_with_no_marker_is_str_repr_and_a_doubled_marker_is_the_one_real_character() {
        for s in ["x", "it's", "a\"b", "it's \"x\"", "\u{e9}", "a\\b", "\n"] {
            assert_eq!(str_repr_standin(s), str_repr(s), "{s:?}");
        }
        assert_eq!(str_repr_standin("\u{10FFFF}\u{10FFFF}"), "'\\U0010ffff'");
        assert_eq!(str_repr_standin(&format!("{}\u{10FFFF}\u{10FFFF}", stand(0xDC41))), "'\\udc41\\U0010ffff'");
    }

    #[test]
    fn the_quote_is_chosen_and_escaped_as_for_the_characters_the_python_string_holds() {
        // an apostrophe and no double quote: the double quote wraps it; both: the single quote wraps and escapes its own
        assert_eq!(str_repr_standin(&format!("it's{}", stand(0xDCFF))), "\"it's\\udcff\"");
        assert_eq!(str_repr_standin(&format!("it's \"x\"{}", stand(0xDCFF))), "'it\\'s \"x\"\\udcff'");
        assert_eq!(str_repr_standin(&format!("a\\b{}", stand(0xDCFF))), "'a\\\\b\\udcff'");
    }
}
