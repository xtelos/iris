//! `json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant, parse_float=_finite_float)` as
//! `localprofiles._decode` calls it, with CPython 3.10's own error messages and positions.
//!
//! A profile file's refusal quotes the decoder (`is not valid JSON (Expecting ',' delimiter at line 3 column 5)`), so the words and
//! the position are part of the answer and a general JSON crate cannot give them. This is `Lib/json/decoder.py` and the C scanner
//! (`Modules/_json.c`) for the shapes a profile file can have, and `tests/session_port.py` replays a recorded set of bad documents
//! through the Python and this reader (`tests/data/json_differential.json`).
//!
//! A lone surrogate escape (`"\ud800"`), which a Python `str` holds and a Rust `String` cannot, is read as the private-use stand-in of
//! `pyprint`, so every check that refuses a non-printable character refuses it, and an echo of it (a key, a file name) prints `\xd800`
//! as the Python's does.

use iris_verdict::text;
use iris_verdict::Value;

/// How deep a document may nest before Python's recursion limit would stop it (the interpreter's 1000, less the dozen frames the CLI
/// is already deep). The exact depth moves with the caller's stack; a profile file is 64 KiB, so this is about the shape and not a
/// boundary anyone relies on.
const MAX_DEPTH: usize = 985;

/// Why a document did not decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    /// `json.JSONDecodeError`: the message, and the 1-based line and column of the position.
    Decode { msg: String, line: usize, col: usize },
    /// One of the three hooks refused: a key (`None` for the document as a whole) and why.
    Refused { key: Option<String>, why: String },
    /// Nested past the recursion limit.
    Deep,
    /// A `ValueError` that is not a `JSONDecodeError` (an integer past the interpreter's digit limit).
    Invalid,
}

struct P {
    s: Vec<char>,
}

type R<T> = Result<T, JsonError>;

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// `json.loads` of `text`, hooks included.
pub fn loads(text: &str) -> R<Value> {
    if text.starts_with('\u{feff}') {
        return Err(P { s: text.chars().collect() }.err("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
    }
    let p = P { s: text.chars().collect() };
    let mut i = p.skip_ws(0);
    let value = p.value(&mut i, 0)?;
    let end = p.skip_ws(i);
    if end != p.s.len() {
        return Err(p.err("Extra data", end));
    }
    Ok(value)
}

impl P {
    fn err(&self, msg: &str, pos: usize) -> JsonError {
        let before = &self.s[..pos.min(self.s.len())];
        let line = before.iter().filter(|&&c| c == '\n').count() + 1;
        let col = match before.iter().rposition(|&c| c == '\n') {
            Some(at) => pos - at,
            None => pos + 1,
        };
        JsonError::Decode { msg: msg.to_string(), line, col }
    }

    fn skip_ws(&self, mut i: usize) -> usize {
        while i < self.s.len() && is_ws(self.s[i]) {
            i += 1;
        }
        i
    }

    fn at(&self, i: usize) -> Option<char> {
        self.s.get(i).copied()
    }

    fn starts(&self, i: usize, lit: &str) -> bool {
        lit.chars().enumerate().all(|(k, c)| self.at(i + k) == Some(c))
    }

    /// `scan_once`: a StopIteration is "Expecting value" at the position it names.
    fn value(&self, i: &mut usize, depth: usize) -> R<Value> {
        let Some(c) = self.at(*i) else { return Err(self.err("Expecting value", *i)) };
        match c {
            '"' => {
                let (s, end) = self.string(*i + 1)?;
                *i = end;
                Ok(Value::Str(s))
            }
            '{' => self.object(i, depth + 1),
            '[' => self.array(i, depth + 1),
            'n' if self.starts(*i, "null") => {
                *i += 4;
                Ok(Value::Null)
            }
            't' if self.starts(*i, "true") => {
                *i += 4;
                Ok(Value::Bool(true))
            }
            'f' if self.starts(*i, "false") => {
                *i += 5;
                Ok(Value::Bool(false))
            }
            'N' if self.starts(*i, "NaN") => Err(constant("NaN")),
            'I' if self.starts(*i, "Infinity") => Err(constant("Infinity")),
            '-' if self.starts(*i, "-Infinity") => Err(constant("-Infinity")),
            _ => self.number(i),
        }
    }

    /// `(-?(?:0|[1-9]\d*))(\.\d+)?([eE][-+]?\d+)?`
    fn number(&self, i: &mut usize) -> R<Value> {
        let start = *i;
        let mut j = start;
        if self.at(j) == Some('-') {
            j += 1;
        }
        match self.at(j) {
            Some('0') => j += 1,
            Some(c) if c.is_ascii_digit() => {
                while self.at(j).is_some_and(|c| c.is_ascii_digit()) {
                    j += 1;
                }
            }
            _ => return Err(self.err("Expecting value", start)),
        }
        let int_end = j;
        let mut is_float = false;
        if self.at(j) == Some('.') && self.at(j + 1).is_some_and(|c| c.is_ascii_digit()) {
            j += 1;
            while self.at(j).is_some_and(|c| c.is_ascii_digit()) {
                j += 1;
            }
            is_float = true;
        }
        if matches!(self.at(j), Some('e' | 'E')) {
            let mut k = j + 1;
            if matches!(self.at(k), Some('+' | '-')) {
                k += 1;
            }
            if self.at(k).is_some_and(|c| c.is_ascii_digit()) {
                while self.at(k).is_some_and(|c| c.is_ascii_digit()) {
                    k += 1;
                }
                j = k;
                is_float = true;
            }
        }
        let token: String = self.s[start..j].iter().collect();
        *i = j;
        if is_float {
            let f: f64 = token.parse().map_err(|_| JsonError::Invalid)?;
            if !f.is_finite() {
                return Err(JsonError::Refused {
                    key: None,
                    why: format!("holds a number too large to be finite ({})", text::printable(&token, Some(20)).as_str()),
                });
            }
            return Ok(Value::Float(f));
        }
        let digits = self.s[start..int_end].iter().filter(|c| c.is_ascii_digit()).count();
        if digits > 4300 {
            return Err(JsonError::Invalid);
        }
        Value::int_from_decimal(&token).ok_or(JsonError::Invalid)
    }

    /// `scanstring(s, end, strict=True)`: the string and the index after its closing quote.
    fn string(&self, mut i: usize) -> R<(String, usize)> {
        let begin = i - 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.at(i) else { return Err(self.err("Unterminated string starting at", begin)) };
            match c {
                '"' => return Ok((out, i + 1)),
                '\\' => {
                    i += 1;
                    let Some(e) = self.at(i) else { return Err(self.err("Unterminated string starting at", begin)) };
                    if e != 'u' {
                        let mapped = match e {
                            '"' => '"',
                            '\\' => '\\',
                            '/' => '/',
                            'b' => '\u{8}',
                            'f' => '\u{c}',
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            _ => return Err(self.err("Invalid \\escape", i - 1)),
                        };
                        out.push(mapped);
                        i += 1;
                    } else {
                        i += 1;
                        let (mut cp, next) = self.hex4(i)?;
                        i = next;
                        if (0xd800..0xdc00).contains(&cp) && self.at(i) == Some('\\') && self.at(i + 1) == Some('u') {
                            let (lo, after) = self.hex4(i + 2)?;
                            if (0xdc00..0xe000).contains(&lo) {
                                cp = 0x10000 + (((cp - 0xd800) << 10) | (lo - 0xdc00));
                                i = after;
                            }
                        }
                        if (0xd800..0xe000).contains(&cp) {
                            crate::pyprint::push_stand_in(&mut out, cp);
                        } else {
                            push_real(&mut out, char::from_u32(cp).unwrap_or('\u{1}'));
                        }
                    }
                }
                c if (c as u32) <= 0x1f => return Err(self.err("Invalid control character at", i)),
                c => {
                    push_real(&mut out, c);
                    i += 1;
                }
            }
        }
    }

    /// Four hex digits at `i` (right after `\u`): the value and the index after them.
    fn hex4(&self, i: usize) -> R<(u32, usize)> {
        if i + 4 > self.s.len() {
            return Err(self.err("Invalid \\uXXXX escape", i - 1));
        }
        let mut v = 0u32;
        for k in 0..4 {
            match self.s[i + k].to_digit(16) {
                Some(d) => v = v * 16 + d,
                None => return Err(self.err("Invalid \\uXXXX escape", i - 1)),
            }
        }
        Ok((v, i + 4))
    }

    fn array(&self, i: &mut usize, depth: usize) -> R<Value> {
        if depth > MAX_DEPTH {
            return Err(JsonError::Deep);
        }
        let mut idx = self.skip_ws(*i + 1);
        let mut items = Vec::new();
        if self.at(idx) != Some(']') {
            loop {
                items.push(self.value(&mut idx, depth)?);
                idx = self.skip_ws(idx);
                if self.at(idx) == Some(']') {
                    break;
                }
                if self.at(idx) != Some(',') {
                    return Err(self.err("Expecting ',' delimiter", idx));
                }
                idx = self.skip_ws(idx + 1);
            }
        }
        *i = idx + 1;
        Ok(Value::List(items))
    }

    fn object(&self, i: &mut usize, depth: usize) -> R<Value> {
        if depth > MAX_DEPTH {
            return Err(JsonError::Deep);
        }
        let mut idx = self.skip_ws(*i + 1);
        let mut pairs: Vec<(String, Value)> = Vec::new();
        if self.at(idx) != Some('}') {
            loop {
                if self.at(idx) != Some('"') {
                    return Err(self.err("Expecting property name enclosed in double quotes", idx));
                }
                let (key, next) = self.string(idx + 1)?;
                idx = self.skip_ws(next);
                if self.at(idx) != Some(':') {
                    return Err(self.err("Expecting ':' delimiter", idx));
                }
                idx = self.skip_ws(idx + 1);
                let value = self.value(&mut idx, depth)?;
                pairs.push((key, value));
                idx = self.skip_ws(idx);
                if self.at(idx) == Some('}') {
                    break;
                }
                if self.at(idx) != Some(',') {
                    return Err(self.err("Expecting ',' delimiter", idx));
                }
                idx = self.skip_ws(idx + 1);
            }
        }
        *i = idx + 1;
        // `_no_duplicates`, called by the scanner once the whole object is read
        let mut seen: Vec<&str> = Vec::new();
        for (k, _) in &pairs {
            if seen.contains(&k.as_str()) {
                return Err(JsonError::Refused {
                    key: Some(k.clone()),
                    why: "appears twice in the object; which one wins would depend on the reader".to_string(),
                });
            }
            seen.push(k);
        }
        Ok(Value::Dict(pairs))
    }
}

/// Push a character read from the document, a real U+10FFFF doubled (see `pyprint::encode_real`).
fn push_real(out: &mut String, c: char) {
    out.push_str(&crate::pyprint::encode_real(c.encode_utf8(&mut [0; 4])));
}

fn constant(token: &str) -> JsonError {
    JsonError::Refused { key: None, why: format!("holds {token}, which is not a JSON number iris will read") }
}

/// The sentence `localprofiles._decode` turns a decode failure into (without the leading "is"/"holds" it does not add): the
/// refusal's `why`, or `None` for a `Refused` the caller passes through as it is.
#[must_use]
pub fn why_not_valid(e: &JsonError) -> Option<String> {
    match e {
        JsonError::Decode { msg, line, col } => {
            Some(format!("is not valid JSON ({} at line {line} column {col})", text::printable(msg, Some(60)).as_str()))
        }
        JsonError::Deep => Some("nests deeper than iris will decode".to_string()),
        JsonError::Invalid => Some("is not valid JSON".to_string()),
        JsonError::Refused { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(text: &str) -> String {
        match loads(text) {
            Err(e) => why_not_valid(&e).unwrap_or_else(|| format!("{e:?}")),
            Ok(v) => format!("ok {v:?}"),
        }
    }

    #[test]
    fn a_valid_document_decodes_and_numbers_are_ints_or_floats() {
        let v = loads(" {\"a\": [1, 2.5, -0, 1e2, true, null, \"x\\u00e9\\n\"]} ").unwrap();
        let Some(Value::List(items)) = v.get("a") else { panic!() };
        assert_eq!(items[0], Value::Int(1));
        assert_eq!(items[1], Value::Float(2.5));
        assert_eq!(items[3], Value::Float(100.0));
        assert_eq!(items[6], Value::Str("x\u{e9}\n".into()));
    }

    #[test]
    fn the_messages_and_positions_are_the_pythons() {
        assert_eq!(bad(""), "is not valid JSON (Expecting value at line 1 column 1)");
        assert_eq!(bad("{"), "is not valid JSON (Expecting property name enclosed in double quotes at line 1 column 2)");
        assert_eq!(bad("{\"a\" 1}"), "is not valid JSON (Expecting ':' delimiter at line 1 column 6)");
        assert_eq!(bad("{\"a\": 1 \"b\"}"), "is not valid JSON (Expecting ',' delimiter at line 1 column 9)");
        assert_eq!(bad("{\"a\": 1,}"), "is not valid JSON (Expecting property name enclosed in double quotes at line 1 column 9)");
        assert_eq!(bad("[1 2]"), "is not valid JSON (Expecting ',' delimiter at line 1 column 4)");
        assert_eq!(bad("{}\n x"), "is not valid JSON (Extra data at line 2 column 2)");
        assert_eq!(bad("\"abc"), "is not valid JSON (Unterminated string starting at at line 1 column 1)");
        assert_eq!(bad("\"a\nb\""), "is not valid JSON (Invalid control character at at line 1 column 3)");
        assert_eq!(bad("\"\\q\""), "is not valid JSON (Invalid \\escape at line 1 column 2)");
        assert_eq!(bad("\"\\u12\""), "is not valid JSON (Invalid \\uXXXX escape at line 1 column 3)");
        assert_eq!(bad("[1,\n 2,\n x]"), "is not valid JSON (Expecting value at line 3 column 2)");
        assert_eq!(bad("\u{feff}{}"), "is not valid JSON (Unexpected UTF-8 BOM (decode using utf-8-sig) at line 1 column 1)");
    }

    #[test]
    fn the_three_hooks_refuse_by_name() {
        assert_eq!(loads("{\"a\": 1, \"a\": 2}"), Err(JsonError::Refused { key: Some("a".into()), why: "appears twice in the object; which one wins would depend on the reader".into() }));
        assert_eq!(loads("[NaN]"), Err(JsonError::Refused { key: None, why: "holds NaN, which is not a JSON number iris will read".into() }));
        assert_eq!(loads("-Infinity"), Err(JsonError::Refused { key: None, why: "holds -Infinity, which is not a JSON number iris will read".into() }));
        assert_eq!(loads("1e999"), Err(JsonError::Refused { key: None, why: "holds a number too large to be finite (1e999)".into() }));
    }

    #[test]
    fn a_syntax_error_after_a_duplicate_key_is_the_syntax_error() {
        // the hook runs when the object closes, so a later syntax error in the same object comes first
        assert!(matches!(loads("{\"a\": 1, \"a\": 2 x}"), Err(JsonError::Decode { .. })));
    }

    #[test]
    fn deep_nesting_and_huge_integers_are_named() {
        assert_eq!(loads(&format!("{}{}", "[".repeat(2000), "]".repeat(2000))), Err(JsonError::Deep));
        assert_eq!(loads(&"9".repeat(5000)), Err(JsonError::Invalid));
    }
}
