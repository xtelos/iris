//! `json.loads(body)` for BYTES, as `flow.load` calls it: CPython 3.10's `detect_encoding`, its `surrogatepass` decode and its
//! scanner, with the interpreter's own error sentences (a flow's refusal quotes them: `Expecting value: line 1 column 1 (char 0)`).
//!
//! The plain decoder, not `localprofiles`' hooked one: `NaN`, `Infinity` and `-Infinity` are numbers (`float('nan')`), a number
//! too large for a float is `inf`, and a key that repeats keeps its first position and takes its last value. A lone surrogate
//! escape (`"\ud800"`) is a Python `str` and not a Rust `String`, so it is read as the stand-in of `iris_session::pyprint`.
//!
//! The decode and the scan work on code points (`u32`), because a position in the message counts characters, not bytes, and
//! `surrogatepass` can yield a surrogate. `tests/script_port.py` records the Python's answer for a corpus of byte strings and
//! `tests/differential.rs` replays it here.

use iris_session::pyprint;
use iris_verdict::pystr;
use iris_verdict::Value;

/// How many levels of `scan_once` the interpreter allows before `RecursionError`, measured on this box through `iris flow validate`:
/// a document with 990 nested lists inside a flow's own object loads, and 991 do not: the interpreter spends one level per CONTAINER,
/// so 991 containers deep is the most (a scalar at the bottom spends nothing, an object at the bottom is one more container).
pub const MAX_DEPTH: usize = 991;

/// Why a body did not decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// A `ValueError`'s text: a `UnicodeDecodeError`, a `JSONDecodeError`, or the integer-digit limit.
    Message(String),
    /// A `RecursionError`.
    Recursion,
}

type R<T> = Result<T, LoadError>;

fn msg<T>(text: String) -> R<T> {
    Err(LoadError::Message(text))
}

// ---------------------------------------------------------------------------------------------------------------------
// bytes to code points
// ---------------------------------------------------------------------------------------------------------------------

/// `json.detect_encoding(b)`.
fn detect_encoding(b: &[u8]) -> &'static str {
    if b.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) || b.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return "utf-32";
    }
    if b.starts_with(&[0xFE, 0xFF]) || b.starts_with(&[0xFF, 0xFE]) {
        return "utf-16";
    }
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return "utf-8-sig";
    }
    if b.len() >= 4 {
        if b[0] == 0 {
            return if b[1] != 0 { "utf-16-be" } else { "utf-32-be" };
        }
        if b[1] == 0 {
            return if b[2] != 0 || b[3] != 0 { "utf-16-le" } else { "utf-32-le" };
        }
    } else if b.len() == 2 {
        if b[0] == 0 {
            return "utf-16-be";
        }
        if b[1] == 0 {
            return "utf-16-le";
        }
    }
    "utf-8"
}

fn range_text(start: usize, end: usize, bytes: &[u8]) -> String {
    if end == start + 1 {
        format!("byte 0x{:02x} in position {start}", bytes[start])
    } else {
        format!("bytes in position {start}-{}", end - 1)
    }
}

fn decode_error(codec: &str, bytes: &[u8], start: usize, end: usize, why: &str) -> LoadError {
    LoadError::Message(format!("'{codec}' codec can't decode {}: {why}", range_text(start, end, bytes)))
}

/// UTF-8 with `surrogatepass`, as `bytes.decode('utf-8', 'surrogatepass')` reads it (CPython's own error ranges).
fn decode_utf8(b: &[u8], codec: &str, surrogatepass: bool) -> R<Vec<u32>> {
    let mut out: Vec<u32> = Vec::with_capacity(b.len());
    let cont = |x: u8| x & 0xC0 == 0x80;
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        if ch < 0x80 {
            out.push(u32::from(ch));
            i += 1;
            continue;
        }
        let left = b.len() - i;
        // the error classes of `ucs1lib_utf8_decode`: (end of the bad range, sentence), or None for a good sequence
        let bad: Option<(usize, &str)> = if ch < 0xC2 {
            Some((i + 1, "invalid start byte"))
        } else if ch < 0xE0 {
            if left < 2 {
                Some((b.len(), "unexpected end of data"))
            } else if !cont(b[i + 1]) {
                Some((i + 1, "invalid continuation byte"))
            } else {
                out.push((u32::from(ch & 0x1F) << 6) | u32::from(b[i + 1] & 0x3F));
                i += 2;
                continue;
            }
        } else if ch < 0xF0 {
            if left < 3 {
                if left < 2 {
                    Some((b.len(), "unexpected end of data"))
                } else {
                    let c2 = b[i + 1];
                    if !cont(c2) || (if c2 < 0xA0 { ch == 0xE0 } else { ch == 0xED }) {
                        Some((i + 1, "invalid continuation byte"))
                    } else {
                        Some((b.len(), "unexpected end of data"))
                    }
                }
            } else {
                let (c2, c3) = (b[i + 1], b[i + 2]);
                if !cont(c2) || (ch == 0xE0 && c2 < 0xA0) || (ch == 0xED && c2 >= 0xA0) {
                    Some((i + 1, "invalid continuation byte"))
                } else if !cont(c3) {
                    Some((i + 2, "invalid continuation byte"))
                } else {
                    out.push((u32::from(ch & 0x0F) << 12) | (u32::from(c2 & 0x3F) << 6) | u32::from(c3 & 0x3F));
                    i += 3;
                    continue;
                }
            }
        } else if ch < 0xF5 {
            if left < 4 {
                if left < 2 {
                    Some((b.len(), "unexpected end of data"))
                } else {
                    let c2 = b[i + 1];
                    if !cont(c2) || (if c2 < 0x90 { ch == 0xF0 } else { ch == 0xF4 }) {
                        Some((i + 1, "invalid continuation byte"))
                    } else if left < 3 {
                        Some((b.len(), "unexpected end of data"))
                    } else if !cont(b[i + 2]) {
                        Some((i + 2, "invalid continuation byte"))
                    } else {
                        Some((b.len(), "unexpected end of data"))
                    }
                }
            } else {
                let (c2, c3, c4) = (b[i + 1], b[i + 2], b[i + 3]);
                if !cont(c2) || (if c2 < 0x90 { ch == 0xF0 } else { ch == 0xF4 }) {
                    Some((i + 1, "invalid continuation byte"))
                } else if !cont(c3) {
                    Some((i + 2, "invalid continuation byte"))
                } else if !cont(c4) {
                    Some((i + 3, "invalid continuation byte"))
                } else {
                    out.push((u32::from(ch & 0x07) << 18) | (u32::from(c2 & 0x3F) << 12) | (u32::from(c3 & 0x3F) << 6) | u32::from(c4 & 0x3F));
                    i += 4;
                    continue;
                }
            }
        } else {
            Some((i + 1, "invalid start byte"))
        };
        let (end, why) = bad.expect("every good sequence continued above");
        // `surrogatepass`: three bytes that encode a surrogate decode to it; anything else re-raises the original error
        if surrogatepass && b.len() - i >= 3 && (b[i] & 0xF0) == 0xE0 && cont(b[i + 1]) && cont(b[i + 2]) {
            let cp = (u32::from(b[i] & 0x0F) << 12) | (u32::from(b[i + 1] & 0x3F) << 6) | u32::from(b[i + 2] & 0x3F);
            if (0xD800..0xE000).contains(&cp) {
                out.push(cp);
                i += 3;
                continue;
            }
        }
        return Err(decode_error(codec, b, i, end, why));
    }
    Ok(out)
}

/// UTF-16 with `surrogatepass`: a unit is two bytes, a surrogate that does not pair stays a lone one.
fn decode_utf16(b: &[u8], base: usize, little: bool, codec: &str) -> R<Vec<u32>> {
    let unit = |k: usize| -> u32 {
        if little { u32::from(b[k]) | (u32::from(b[k + 1]) << 8) } else { (u32::from(b[k]) << 8) | u32::from(b[k + 1]) }
    };
    let mut out = Vec::new();
    let mut i = base;
    while i + 1 < b.len() {
        let u = unit(i);
        if (0xD800..0xDC00).contains(&u) && i + 3 < b.len() {
            let low = unit(i + 2);
            if (0xDC00..0xE000).contains(&low) {
                out.push(0x10000 + ((u - 0xD800) << 10) + (low - 0xDC00));
                i += 4;
                continue;
            }
        }
        out.push(u);
        i += 2;
    }
    if i < b.len() {
        return Err(decode_error(codec, b, i, b.len(), "truncated data"));
    }
    Ok(out)
}

/// UTF-32 with `surrogatepass`.
fn decode_utf32(b: &[u8], base: usize, little: bool, codec: &str) -> R<Vec<u32>> {
    let mut out = Vec::new();
    let mut i = base;
    while i + 3 < b.len() {
        let w = [b[i], b[i + 1], b[i + 2], b[i + 3]];
        let v = if little { u32::from_le_bytes(w) } else { u32::from_be_bytes(w) };
        if v > 0x10FFFF {
            return Err(decode_error(codec, b, i, i + 4, "code point not in range(0x110000)"));
        }
        out.push(v);
        i += 4;
    }
    if i < b.len() {
        return Err(decode_error(codec, b, i, b.len(), "truncated data"));
    }
    Ok(out)
}

/// `body.decode(detect_encoding(body), 'surrogatepass')`.
fn decode(body: &[u8]) -> R<Vec<u32>> {
    match detect_encoding(body) {
        "utf-8" => decode_utf8(body, "utf-8", true),
        "utf-8-sig" => decode_utf8(&body[3..], "utf-8", true),
        "utf-16-le" => decode_utf16(body, 0, true, "utf-16-le"),
        "utf-16-be" => decode_utf16(body, 0, false, "utf-16-be"),
        "utf-16" => {
            let little = body.starts_with(&[0xFF, 0xFE]);
            decode_utf16(body, 2, little, if little { "utf-16-le" } else { "utf-16-be" })
        }
        "utf-32-le" => decode_utf32(body, 0, true, "utf-32-le"),
        "utf-32-be" => decode_utf32(body, 0, false, "utf-32-be"),
        _ => {
            let little = body.starts_with(&[0xFF, 0xFE, 0x00, 0x00]);
            decode_utf32(body, 4, little, if little { "utf-32-le" } else { "utf-32-be" })
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the scanner
// ---------------------------------------------------------------------------------------------------------------------

struct P {
    s: Vec<u32>,
    /// The most containers deep a value may nest: [`MAX_DEPTH`] for a flow's reader, less for a caller whose own call chain is deeper.
    max_depth: usize,
}

fn is_ws(c: u32) -> bool {
    matches!(c, 0x20 | 0x09 | 0x0A | 0x0D)
}

fn is_digit(c: Option<u32>) -> bool {
    c.is_some_and(|c| (0x30..=0x39).contains(&c))
}

impl P {
    fn err<T>(&self, text: &str, pos: usize) -> R<T> {
        let before = &self.s[..pos.min(self.s.len())];
        let line = before.iter().filter(|&&c| c == 0x0A).count() + 1;
        let col = match before.iter().rposition(|&c| c == 0x0A) {
            Some(at) => pos - at,
            None => pos + 1,
        };
        msg(format!("{text}: line {line} column {col} (char {pos})"))
    }

    fn skip_ws(&self, mut i: usize) -> usize {
        while i < self.s.len() && is_ws(self.s[i]) {
            i += 1;
        }
        i
    }

    fn at(&self, i: usize) -> Option<u32> {
        self.s.get(i).copied()
    }

    fn starts(&self, i: usize, lit: &str) -> bool {
        lit.chars().enumerate().all(|(k, c)| self.at(i + k) == Some(c as u32))
    }

    fn value(&self, i: &mut usize, depth: usize) -> R<Value> {
        let Some(c) = self.at(*i) else { return self.err("Expecting value", *i) };
        match char::from_u32(c) {
            Some('"') => {
                let (s, end) = self.string(*i + 1)?;
                *i = end;
                Ok(Value::Str(s))
            }
            Some('{') => self.object(i, depth + 1),
            Some('[') => self.array(i, depth + 1),
            Some('n') if self.starts(*i, "null") => {
                *i += 4;
                Ok(Value::Null)
            }
            Some('t') if self.starts(*i, "true") => {
                *i += 4;
                Ok(Value::Bool(true))
            }
            Some('f') if self.starts(*i, "false") => {
                *i += 5;
                Ok(Value::Bool(false))
            }
            Some('N') if self.starts(*i, "NaN") => {
                *i += 3;
                Ok(Value::Float(f64::NAN))
            }
            Some('I') if self.starts(*i, "Infinity") => {
                *i += 8;
                Ok(Value::Float(f64::INFINITY))
            }
            Some('-') if self.starts(*i, "-Infinity") => {
                *i += 9;
                Ok(Value::Float(f64::NEG_INFINITY))
            }
            _ => self.number(i),
        }
    }

    /// `(-?(?:0|[1-9]\d*))(\.\d+)?([eE][-+]?\d+)?`
    fn number(&self, i: &mut usize) -> R<Value> {
        let start = *i;
        let mut j = start;
        if self.at(j) == Some(0x2D) {
            j += 1;
        }
        match self.at(j) {
            Some(0x30) => j += 1,
            Some(c) if (0x31..=0x39).contains(&c) => {
                while is_digit(self.at(j)) {
                    j += 1;
                }
            }
            _ => return self.err("Expecting value", start),
        }
        let int_end = j;
        let mut is_float = false;
        if self.at(j) == Some(0x2E) && is_digit(self.at(j + 1)) {
            j += 1;
            while is_digit(self.at(j)) {
                j += 1;
            }
            is_float = true;
        }
        if matches!(self.at(j), Some(0x65 | 0x45)) {
            let mut k = j + 1;
            if matches!(self.at(k), Some(0x2B | 0x2D)) {
                k += 1;
            }
            if is_digit(self.at(k)) {
                while is_digit(self.at(k)) {
                    k += 1;
                }
                j = k;
                is_float = true;
            }
        }
        let token: String = self.s[start..j].iter().filter_map(|&c| char::from_u32(c)).collect();
        *i = j;
        if is_float {
            let f = pystr::float_from_str(&token).ok_or_else(|| LoadError::Message("invalid float".to_string()))?;
            return Ok(Value::Float(f));
        }
        let digits = self.s[start..int_end].iter().filter(|&&c| (0x30..=0x39).contains(&c)).count();
        if digits > 4300 {
            return msg(format!(
                "Exceeds the limit (4300) for integer string conversion: value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
            ));
        }
        Value::int_from_decimal(&token).ok_or_else(|| LoadError::Message("invalid integer".to_string()))
    }

    /// `scanstring(s, end, strict=True)`: the string and the index after its closing quote.
    fn string(&self, mut i: usize) -> R<(String, usize)> {
        let begin = i - 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.at(i) else { return self.err("Unterminated string starting at", begin) };
            match c {
                0x22 => return Ok((out, i + 1)),
                0x5C => {
                    i += 1;
                    let Some(e) = self.at(i) else { return self.err("Unterminated string starting at", begin) };
                    if e != 0x75 {
                        let mapped = match char::from_u32(e) {
                            Some('"') => '"',
                            Some('\\') => '\\',
                            Some('/') => '/',
                            Some('b') => '\u{8}',
                            Some('f') => '\u{c}',
                            Some('n') => '\n',
                            Some('r') => '\r',
                            Some('t') => '\t',
                            _ => return self.err("Invalid \\escape", i - 1),
                        };
                        out.push(mapped);
                        i += 1;
                    } else {
                        i += 1;
                        let (mut cp, next) = self.hex4(i)?;
                        i = next;
                        if (0xD800..0xDC00).contains(&cp) && self.at(i) == Some(0x5C) && self.at(i + 1) == Some(0x75) {
                            let (lo, after) = self.hex4(i + 2)?;
                            if (0xDC00..0xE000).contains(&lo) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                                i = after;
                            }
                        }
                        push_cp(&mut out, cp);
                    }
                }
                c if c <= 0x1F => return self.err("Invalid control character at", i),
                c => {
                    push_cp(&mut out, c);
                    i += 1;
                }
            }
        }
    }

    /// Four hex digits at `i` (right after `\u`): the value and the index after them.
    fn hex4(&self, i: usize) -> R<(u32, usize)> {
        if i + 4 > self.s.len() {
            return self.err("Invalid \\uXXXX escape", i - 1);
        }
        let mut v = 0u32;
        for k in 0..4 {
            match char::from_u32(self.s[i + k]).and_then(|c| c.to_digit(16)) {
                Some(d) => v = v * 16 + d,
                None => return self.err("Invalid \\uXXXX escape", i - 1),
            }
        }
        Ok((v, i + 4))
    }

    fn array(&self, i: &mut usize, depth: usize) -> R<Value> {
        if depth > self.max_depth {
            return Err(LoadError::Recursion);
        }
        let mut idx = self.skip_ws(*i + 1);
        let mut items = Vec::new();
        if self.at(idx) != Some(0x5D) {
            loop {
                items.push(self.value(&mut idx, depth)?);
                idx = self.skip_ws(idx);
                if self.at(idx) == Some(0x5D) {
                    break;
                }
                if self.at(idx) != Some(0x2C) {
                    return self.err("Expecting ',' delimiter", idx);
                }
                idx = self.skip_ws(idx + 1);
            }
        }
        *i = idx + 1;
        Ok(Value::List(items))
    }

    fn object(&self, i: &mut usize, depth: usize) -> R<Value> {
        if depth > self.max_depth {
            return Err(LoadError::Recursion);
        }
        let mut idx = self.skip_ws(*i + 1);
        let mut out = Value::Dict(Vec::new());
        if self.at(idx) != Some(0x7D) {
            loop {
                if self.at(idx) != Some(0x22) {
                    return self.err("Expecting property name enclosed in double quotes", idx);
                }
                let (key, next) = self.string(idx + 1)?;
                idx = self.skip_ws(next);
                if self.at(idx) != Some(0x3A) {
                    return self.err("Expecting ':' delimiter", idx);
                }
                idx = self.skip_ws(idx + 1);
                let value = self.value(&mut idx, depth)?;
                // a repeated key keeps its first position and takes its last value
                out.insert(&key, value);
                idx = self.skip_ws(idx);
                if self.at(idx) == Some(0x7D) {
                    break;
                }
                if self.at(idx) != Some(0x2C) {
                    return self.err("Expecting ',' delimiter", idx);
                }
                idx = self.skip_ws(idx + 1);
            }
        }
        *i = idx + 1;
        Ok(out)
    }
}

/// Append the code point `cp` of the document: a real character as itself (a real U+10FFFF doubled), a surrogate as its stand-in.
fn push_cp(out: &mut String, cp: u32) {
    if (0xD800..0xE000).contains(&cp) {
        pyprint::push_stand_in(out, cp);
    } else {
        let c = char::from_u32(cp).unwrap_or('\u{1}');
        out.push_str(&pyprint::encode_real(c.encode_utf8(&mut [0; 4])));
    }
}

/// `json.loads(body)`.
pub fn loads(body: &[u8]) -> R<Value> {
    // `json.loads(bytes)` decodes and goes straight to the scanner: the BOM refusal is for a `str` argument only
    let s = decode(body)?;
    let p = P { s, max_depth: MAX_DEPTH };
    let mut i = p.skip_ws(0);
    let value = p.value(&mut i, 0)?;
    let end = p.skip_ws(i);
    if end != p.s.len() {
        return p.err("Extra data", end);
    }
    Ok(value)
}

/// `json.load(fh)` of a file opened with `open(path, encoding="utf-8")`: a strict UTF-8 read with universal newlines (a CRLF and a
/// lone CR are one LF, which moves every position the decoder names), then `loads` of the `str`, which refuses a leading BOM.
pub fn loads_text(body: &[u8]) -> R<Value> {
    loads_text_limited(body, MAX_DEPTH)
}

/// [`loads_text`] for a caller whose own call chain is deeper than a flow's: `max_depth` is the most containers deep the interpreter reads from there (a `python3 -m` entry point
/// spends its `runpy` frames before the scanner starts: measured for `iris.timeline_schema`, 990 containers load and 991 are a `RecursionError`).
pub fn loads_text_limited(body: &[u8], max_depth: usize) -> R<Value> {
    let decoded = decode_utf8(body, "utf-8", false)?;
    let mut s = Vec::with_capacity(decoded.len());
    let mut i = 0;
    while i < decoded.len() {
        if decoded[i] == 0x0D {
            s.push(0x0A);
            if decoded.get(i + 1) == Some(&0x0A) {
                i += 1;
            }
        } else {
            s.push(decoded[i]);
        }
        i += 1;
    }
    let p = P { s, max_depth };
    if p.s.first() == Some(&0xFEFF) {
        return p.err("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0);
    }
    let mut i = p.skip_ws(0);
    let value = p.value(&mut i, 0)?;
    let end = p.skip_ws(i);
    if end != p.s.len() {
        return p.err("Extra data", end);
    }
    Ok(value)
}
