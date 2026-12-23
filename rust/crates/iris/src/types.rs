//! The `type=` functions of the frozen CLI, and `int(text)`, as argparse applies them.
//!
//! argparse calls the function on the raw text; a `ValueError` or `TypeError` becomes `invalid <type> value: <repr>`, an
//! `ArgumentTypeError` becomes its own message. Every function here returns that message (the part after
//! `argument --flag: `), or `Ok` when the value is accepted. The Python's answers are the oracle: `parse_differential.json`
//! replays a corpus of values through `tests/front_grammar.py`'s real parser.

use iris_verdict::{pystr, text};

use crate::grammar::{ALLOWABLE, DPR_MAX, DPR_MIN, NEVER};
use crate::model::Type;

/// Python's limit on the digits of an `int` parsed from text (`sys.get_int_max_str_digits()`: 4300 since 3.10.7).
const INT_MAX_STR_DIGITS: usize = 4300;

fn is_py_ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// `int(text, 10)` for a `str`: `None` where Python raises `ValueError`; else the value, saturated at the `i64` bounds (every
/// caller only compares it with a small range). Reproduces what CPython does BEFORE the digits are read, as
/// `pystr::float_from_str` does for `float`: a non-ASCII decimal digit becomes its ASCII digit, a non-ASCII space becomes
/// a space, any other character at or past 127 is an error; the ASCII whitespace at both ends goes; an optional sign; digits
/// with a single underscore between two digits; nothing else.
#[must_use]
pub fn py_int(s: &str) -> Option<i64> {
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        if cp < 127 {
            mapped.push(c);
        } else if pystr::is_space(c) {
            mapped.push(' ');
        } else if let Some(v) = pystr::decimal_value(c) {
            mapped.push(char::from(b'0' + v as u8));
        } else {
            return None;
        }
    }
    let trimmed = mapped.trim_matches(is_py_ascii_space);
    let (negative, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    if body.is_empty() {
        return None;
    }
    let mut digits = 0usize;
    let mut prev_digit = false;
    let mut value: i128 = 0;
    for c in body.chars() {
        if c == '_' {
            if !prev_digit {
                return None;
            }
            prev_digit = false;
        } else if c.is_ascii_digit() {
            digits += 1;
            prev_digit = true;
            value = value.saturating_mul(10).saturating_add(i128::from(c as u8 - b'0'));
        } else {
            return None;
        }
    }
    if !prev_digit || digits > INT_MAX_STR_DIGITS {
        return None;
    }
    let signed = if negative { -value } else { value };
    Some(signed.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}

/// `str(int(text, 10))`: the canonical decimal text of the integer `py_int` reads, EXACT past the `i64` bounds (`py_int` saturates). `None` where
/// `int()` raises. A refusal that names the number a caller typed (`--ready-nth 99999999999999999999`) says it with these digits.
#[must_use]
pub fn py_int_text(s: &str) -> Option<String> {
    py_int(s)?;
    let mut digits = String::new();
    let mut negative = false;
    let mapped: String = s
        .chars()
        .map(|c| if (c as u32) < 127 { c } else if pystr::is_space(c) { ' ' } else { pystr::decimal_value(c).map_or('?', |v| char::from(b'0' + v as u8)) })
        .collect();
    let trimmed = mapped.trim_matches(is_py_ascii_space);
    let body = match trimmed.strip_prefix('-') {
        Some(rest) => {
            negative = true;
            rest
        }
        None => trimmed.strip_prefix('+').unwrap_or(trimmed),
    };
    digits.extend(body.chars().filter(char::is_ascii_digit));
    let digits = digits.trim_start_matches('0');
    Some(if digits.is_empty() { "0".to_string() } else if negative { format!("-{digits}") } else { digits.to_string() })
}

/// Caller text (an argv string) the way every string that is PRINTED is held: a real U+10FFFF written doubled (`iris_session::pyprint::encode_real`), so the
/// escapes and the JSON writer, which read U+10FFFF then a plane-15 character as a lone surrogate, take the caller's two real characters for what they are. Call
/// it at the site that PUTS caller text into a printed document (a `Value::Str` echo, a `printable`); never on text that is dialled, opened or measured, and never on
/// text that goes to `str_repr` (which spells the character itself).
#[must_use]
pub fn typed(text: &str) -> String {
    iris_session::pyprint::encode_real(text)
}

/// `str.strip()` with no argument: Unicode whitespace, as `str.isspace` says.
fn py_strip(s: &str) -> &str {
    s.trim_matches(pystr::is_space)
}

/// `policy.scheme_arg`: the message of the `ArgumentTypeError`, or `None` when the scheme is accepted.
fn scheme_problem(value: &str) -> Option<String> {
    let lowered = pystr::lower(py_strip(value));
    let name = py_strip(lowered.trim_end_matches(':'));
    let allowable = ALLOWABLE.join(", ");
    if name.is_empty() {
        return Some(format!("name a scheme (allowable: {allowable})"));
    }
    if NEVER.contains(&name) {
        return Some(format!("{} is never allowable: it executes in the page", pystr::str_repr(name)));
    }
    if !ALLOWABLE.contains(&name) {
        let shown = text::printable(name, Some(40));
        return Some(format!("{} is not an allowable scheme (allowable: {allowable})", pystr::str_repr(shown.as_str())));
    }
    None
}

/// `repr(value)`, reading the stand-in of a lone surrogate as the surrogate it is when `standin` says the argv went through `os.fsdecode` (P8-48c, [`crate::argparse::parse_decoded`]).
fn repr(value: &str, standin: bool) -> String {
    if standin { pystr::str_repr_standin(value) } else { pystr::str_repr(value) }
}

/// `cli._dpr_arg`: the message of the `ArgumentTypeError`, or `None` when the ratio is whole and in range.
fn dpr_problem(value: &str, standin: bool) -> Option<String> {
    match py_int(value) {
        Some(ratio) if (DPR_MIN..=DPR_MAX).contains(&ratio) => None,
        _ => Some(format!("--dpr must be a whole number from {DPR_MIN} to {DPR_MAX}, got {}", repr(value, standin))),
    }
}

/// What argparse says about `value` for an argument of this type: `None` when it converts, else the message after
/// `argument <name>: `.
#[must_use]
pub fn problem(ty: Type, value: &str, standin: bool) -> Option<String> {
    match ty {
        Type::Plain | Type::Viewport | Type::Nth => None,
        Type::Int => py_int(value).is_none().then(|| format!("invalid int value: {}", repr(value, standin))),
        Type::Float => pystr::float_from_str(value).is_none().then(|| format!("invalid float value: {}", repr(value, standin))),
        Type::Scheme => scheme_problem(value),
        Type::Dpr => dpr_problem(value, standin),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_reads_what_python_reads() {
        for (text, want) in [
            ("5", Some(5)),
            (" 7 ", Some(7)),
            ("+3", Some(3)),
            ("-0", Some(0)),
            ("007", Some(7)),
            ("1_0", Some(10)),
            ("\u{663}", Some(3)),
            ("1\u{2003}", Some(1)),
        ] {
            assert_eq!(py_int(text), want, "{text:?}");
        }
        for text in ["", " ", "x", "1.0", "1e3", "0x10", "_1", "1_", "1__0", "--5", "+-5", "1 2", "\u{e9}", "5\u{0}", "5\u{7f}"] {
            assert_eq!(py_int(text), None, "{text:?}");
        }
    }

    #[test]
    fn int_saturates_and_honours_the_digit_limit() {
        assert_eq!(py_int("99999999999999999999999999"), Some(i64::MAX));
        assert_eq!(py_int("-99999999999999999999999999"), Some(i64::MIN));
        assert_eq!(py_int(&"9".repeat(INT_MAX_STR_DIGITS)), Some(i64::MAX));
        assert_eq!(py_int(&"9".repeat(INT_MAX_STR_DIGITS + 1)), None);
    }

    #[test]
    fn the_dpr_message_is_the_pythons() {
        assert_eq!(dpr_problem("0", false).as_deref(), Some("--dpr must be a whole number from 1 to 4, got '0'"));
        assert_eq!(dpr_problem("nan", false).as_deref(), Some("--dpr must be a whole number from 1 to 4, got 'nan'"));
        assert_eq!(dpr_problem("2", false), None);
        assert_eq!(dpr_problem("4", false), None);
        assert_eq!(dpr_problem("5", false).as_deref(), Some("--dpr must be a whole number from 1 to 4, got '5'"));
    }

    #[test]
    fn the_scheme_messages_are_the_pythons() {
        assert_eq!(scheme_problem("file"), None);
        assert_eq!(scheme_problem(" View-Source: "), None);
        assert_eq!(scheme_problem("").as_deref(), Some("name a scheme (allowable: file, view-source)"));
        assert_eq!(scheme_problem("JavaScript:").as_deref(), Some("'javascript' is never allowable: it executes in the page"));
        assert_eq!(scheme_problem("ftp").as_deref(), Some("'ftp' is not an allowable scheme (allowable: file, view-source)"));
    }

    #[test]
    fn a_type_that_never_fails_never_fails() {
        for ty in [Type::Plain, Type::Viewport, Type::Nth] {
            assert_eq!(problem(ty, "nan", false), None);
            assert_eq!(problem(ty, "", false), None);
        }
        assert_eq!(problem(Type::Float, "nan", false), None);
        assert!(problem(Type::Float, "x", false).is_some());
        assert_eq!(problem(Type::Int, "x", false).as_deref(), Some("invalid int value: 'x'"));
    }
}
