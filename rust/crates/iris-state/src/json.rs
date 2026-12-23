//! The JSON the registries are written in, read and written as the frozen Python's `json` module does (C-5).
//!
//! The two implementations share `sessions.json` and `servers.json`, and a reaper acts on what a file says: a Rust
//! reader that reads one record differently from the Python is a delete or a signal aimed at the wrong thing. So this is
//! not a general JSON library. It is `json.load` and `json.dump(indent=2)` of CPython 3.10, where they matter:
//!
//! * the constants `NaN`, `Infinity` and `-Infinity` are numbers (Python accepts them, `serde_json` refuses them);
//! * an integer is exact at any size up to the interpreter's 4300-digit conversion limit (past it Python raises, which
//!   `registry.Store._load` reads as `corrupt`), and a number with a fraction or an exponent is a float;
//! * a string is strict (a control character below U+0020 is an error), `\uXXXX` pairs combine, and a repeated key
//!   keeps its first position and takes its last value;
//! * the whole document must be UTF-8 and one value, with only the four JSON whitespace characters around it, and a
//!   leading byte order mark is an error.
//!
//! **Where this is stricter than the Python, on purpose** (a file Rust cannot read is `corrupt` to Rust, which refuses
//! to reap from it or write over it, so every difference below is in the safe direction; the Python reaper still reads
//! the file):
//!
//! * a LONE SURROGATE escape (`"\ud800"`): the Python holds it in a `str`, a Rust `String` cannot. The whole file is
//!   refused ([`ParseError::LoneSurrogate`]).
//! * nesting deeper than [`MAX_DEPTH`]: the Python's limit is the interpreter's recursion limit less the caller's depth
//!   (measured on this box: `Store._load` reads 992 levels of arrays from the CLI's stack, fewer from a deeper one, and 5000
//!   is `corrupt` to both), and a registry is four levels deep. Rust stops at 128 and never reads a file the Python calls too
//!   deep.

use std::collections::HashMap;

use iris_verdict::pystr;
use iris_verdict::Value;

/// How deep a document may nest before it is refused. A registry is four levels deep; the Python's own limit is
/// about 990, so a file past this is one the Python might read and Rust will not (the safe direction).
pub const MAX_DEPTH: usize = 128;

/// CPython 3.10.7+ refuses to turn a decimal string of more than this many digits into an `int`; `json.load` of a
/// longer integer literal raises `ValueError`.
pub const INT_DIGIT_LIMIT: usize = 4300;

/// Why a document is not a value the registries can use. Every one reads as `corrupt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Not UTF-8.
    Utf8,
    /// Not JSON as the Python reads it.
    Syntax,
    /// An integer literal longer than the interpreter converts.
    IntegerTooLong,
    /// Nested past [`MAX_DEPTH`].
    Depth,
    /// A `\uD800`-`\uDFFF` escape that is not half of a valid pair: a Python `str` can hold it, a Rust `String` cannot.
    LoneSurrogate,
}

/// `json.loads(text)` for the whole of `bytes`.
pub fn loads(bytes: &[u8]) -> Result<Value, ParseError> {
    parse(bytes, Mode::Strict)
}

/// `json.loads(text)` for a document a PAGE can write into (a browser's reply, a probe's answer): a lone surrogate escape, which the Python's `str` holds and a Rust
/// `String` cannot, is stood in as `iris_verdict::standin` writes it (so the text escapes spell it `\xd800` as the Python does), a high surrogate followed by
/// anything but a low one is a lone high surrogate AND the next character (CPython's scanner), and a REAL U+10FFFF is doubled so no page can forge a stand-in.
/// The registries keep the strict [`loads`]: a record with a lone surrogate in it is not one iris wrote.
pub fn loads_standin(bytes: &[u8]) -> Result<Value, ParseError> {
    parse(bytes, Mode::Standin)
}

/// `json.loads(text)` for the JSON TEXT a probe returned as a string (`JSON.stringify(...)` run in the page): the one decoder of a page-built answer.
///
/// The text is a string value the CDP decoder ([`loads_standin`], in `iris-cdp`) has ALREADY read, so it is already stand-in encoded: a lone surrogate the page
/// held raw is a stand-in pair in it, and a real U+10FFFF is already doubled. This reads the lone surrogate ESCAPES the probe's own `JSON.stringify` writes (a
/// well-formed `stringify` writes a lone surrogate as the six characters `\ud83c`, which an emoji cut at a UTF-16 unit leaves) as a stand-in too, and leaves every
/// literal character as it is: running [`loads_standin`] over the text again would double a real U+10FFFF a second time, and a doubled marker the text
/// already holds, followed by a plane-15 character, would read as a stand-in no page wrote. A strict [`loads`] here is the false green this exists to close: the
/// reading fails, reads as nothing, and the check it feeds never fires.
///
/// It is also the reader of a CALLER's text that is already encoded the same way and is a `str` in the Python (`act --steps`, argv or the MCP argument: `batch::steps_plan`): the
/// Python's `json.loads(str)` accepts a lone surrogate escape there, and listing the file under `CALLER_TEXT` in `probe_decoders.rs` is how the census holds it to this reader.
pub fn loads_probe(bytes: &[u8]) -> Result<Value, ParseError> {
    parse(bytes, Mode::Probe)
}

/// How a string is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A lone surrogate is an error (the registries, the files iris wrote).
    Strict,
    /// Text from outside: a lone surrogate is stood in, a real U+10FFFF is doubled ([`loads_standin`]).
    Standin,
    /// Text the stand-in decoder already read: a lone surrogate ESCAPE is stood in, a literal character is kept as it is ([`loads_probe`]).
    Probe,
}

fn parse(bytes: &[u8], mode: Mode) -> Result<Value, ParseError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::Utf8)?;
    let mut p = Parser { b: text.as_bytes(), text, i: 0, mode, vals: Vec::new(), pairs: Vec::new() };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(ParseError::Syntax);
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    text: &'a str,
    i: usize,
    mode: Mode,
    /// Scratch stacks the open lists and objects push their members on (each takes back its own tail when it closes), so a container is built
    /// EXACTLY sized by one `collect` and never by doubling (a `Vec` grown a push at a time keeps up to twice the room it uses, and a page's
    /// DOM tree is millions of small ones).
    vals: Vec<Value>,
    pairs: Vec<(String, Value)>,
}

/// An object with at least this many members finds a repeated key by a hash map; a smaller one by a scan of its own members (no key is copied).
const SCAN_LIMIT: usize = 16;

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.b[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        let Some(&c) = self.b.get(self.i) else { return Err(ParseError::Syntax) };
        match c {
            b'"' => self.string().map(Value::Str),
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'n' if self.eat("null") => Ok(Value::Null),
            b't' if self.eat("true") => Ok(Value::Bool(true)),
            b'f' if self.eat("false") => Ok(Value::Bool(false)),
            b'N' if self.eat("NaN") => Ok(Value::Float(f64::NAN)),
            b'I' if self.eat("Infinity") => Ok(Value::Float(f64::INFINITY)),
            b'-' if self.b[self.i..].starts_with(b"-Infinity") => {
                self.i += "-Infinity".len();
                Ok(Value::Float(f64::NEG_INFINITY))
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(ParseError::Syntax),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError::Depth);
        }
        self.i += 1;
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Value::List(Vec::new()));
        }
        let base = self.vals.len();
        loop {
            self.ws();
            let v = self.value(depth)?;
            self.vals.push(v);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::List(self.vals.drain(base..).collect()));
                }
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError::Depth);
        }
        self.i += 1;
        // CPython's `dict` semantics (a repeated key keeps its FIRST position and takes its LAST value) in linear time: `Value::insert`
        // scans the whole object for the key, so n keys cost n squared (100,000 keys took 47 s, under the registry lock).
        // Its members sit on `self.pairs` from `base` on while it is open; a small object finds a repeat by scanning them, a large one by a map built once it grows.
        let mut at: Option<HashMap<String, usize>> = None;
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Value::Dict(Vec::new()));
        }
        let base = self.pairs.len();
        loop {
            self.ws();
            if self.b.get(self.i) != Some(&b'"') {
                return Err(ParseError::Syntax);
            }
            let key = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err(ParseError::Syntax);
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth)?;
            let seen = match &at {
                Some(map) => map.get(&key).copied(),
                None => self.pairs[base..].iter().position(|(k, _)| *k == key),
            };
            match seen {
                Some(slot) => self.pairs[base + slot].1 = v,
                None => {
                    if let Some(map) = &mut at {
                        map.insert(key.clone(), self.pairs.len() - base);
                    }
                    self.pairs.push((key, v));
                    if at.is_none() && self.pairs.len() - base >= SCAN_LIMIT {
                        at = Some(self.pairs[base..].iter().enumerate().map(|(n, (k, _))| (k.clone(), n)).collect());
                    }
                }
            }
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Dict(self.pairs.drain(base..).collect()));
                }
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(ParseError::Syntax),
        }
        let int_end = self.i;
        let mut is_float = false;
        // A fraction only when a digit follows the dot, an exponent only when digits follow it: otherwise the number
        // ends here and the next character is the caller's error, as the C scanner does it.
        if self.b.get(self.i) == Some(&b'.') && matches!(self.b.get(self.i + 1), Some(b'0'..=b'9')) {
            is_float = true;
            self.i += 1;
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            let mut j = self.i + 1;
            if matches!(self.b.get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            if matches!(self.b.get(j), Some(b'0'..=b'9')) {
                is_float = true;
                while matches!(self.b.get(j), Some(b'0'..=b'9')) {
                    j += 1;
                }
                self.i = j;
            }
        }
        let literal = &self.text[start..self.i];
        if is_float {
            // Rust's parse is correctly rounded, as `float()` is; `1e400` is infinity in both.
            return literal.parse::<f64>().map(Value::Float).map_err(|_| ParseError::Syntax);
        }
        let digits = &self.text[start..int_end];
        if digits.trim_start_matches('-').len() > INT_DIGIT_LIMIT {
            return Err(ParseError::IntegerTooLong);
        }
        Value::int_from_decimal(digits).ok_or(ParseError::Syntax)
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let h = self.b.get(at..at + 4)?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.i += 1; // the opening quote
        // The common string, with no escape, no control character and no U+10FFFF (its first byte is F4), is one exactly sized copy of the text between the quotes.
        let from = self.i;
        let run = self.b[from..].iter().position(|&c| c == b'"' || c == b'\\' || c < 0x20 || c >= 0xF4).unwrap_or(self.b.len() - from);
        if self.b.get(from + run) == Some(&b'"') {
            self.i = from + run + 1;
            return Ok(self.text[from..from + run].to_string());
        }
        let mut out = String::new();
        loop {
            let Some(&c) = self.b.get(self.i) else { return Err(ParseError::Syntax) };
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let Some(&e) = self.b.get(self.i + 1) else { return Err(ParseError::Syntax) };
                    self.i += 2;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4(self.i).ok_or(ParseError::Syntax)?;
                            self.i += 4;
                            // `Some(cp)`: a lone surrogate, to be stood in (only when the caller asked for it)
                            let mut lone: Option<u32> = None;
                            let scalar = if (0xD800..0xDC00).contains(&u) {
                                // a high surrogate combines only with an immediately following `\u` low surrogate
                                let low = if self.b.get(self.i) == Some(&b'\\') && self.b.get(self.i + 1) == Some(&b'u') { self.hex4(self.i + 2).filter(|lo| (0xDC00..0xE000).contains(lo)) } else { None };
                                match low {
                                    Some(lo) => {
                                        self.i += 6;
                                        0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                                    }
                                    None if self.mode != Mode::Strict => {
                                        lone = Some(u);
                                        0
                                    }
                                    None => return Err(ParseError::LoneSurrogate),
                                }
                            } else if (0xDC00..0xE000).contains(&u) {
                                if self.mode == Mode::Strict {
                                    return Err(ParseError::LoneSurrogate);
                                }
                                lone = Some(u);
                                0
                            } else {
                                u
                            };
                            match lone {
                                Some(cp) => iris_verdict::standin::push(&mut out, cp),
                                None => {
                                    let ch = char::from_u32(scalar).ok_or(ParseError::Syntax)?;
                                    out.push(ch);
                                    // an ESCAPE for U+10FFFF (`\udbff\udfff`) is a real character nobody has encoded, in either reading
                                    if self.mode != Mode::Strict && ch == iris_verdict::standin::MARK {
                                        out.push(ch);
                                    }
                                }
                            }
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
                0..=0x1F => return Err(ParseError::Syntax),
                _ => {
                    // copy one whole UTF-8 scalar (the text is valid UTF-8, so `i` is on a boundary)
                    let rest = &self.text[self.i..];
                    let ch = rest.chars().next().ok_or(ParseError::Syntax)?;
                    out.push(ch);
                    if self.mode == Mode::Standin && ch == iris_verdict::standin::MARK {
                        // a REAL U+10FFFF is written doubled, so a marker followed by a plane-15 character is always a stand-in
                        out.push(ch);
                    }
                    self.i += ch.len_utf8();
                }
            }
        }
    }
}

/// `json.dumps(value, indent=2)`: two-space indent, `ensure_ascii`, keys in the order they were inserted, `NaN` and the
/// infinities as the Python writes them, no trailing newline.
#[must_use]
pub fn dumps_indent2(value: &Value) -> String {
    dumps_indent(value, 2)
}

/// `json.dumps(value, indent=width)` (the ledger of P8-29 is written with `indent=1`): the same writer, another width.
#[must_use]
pub fn dumps_indent(value: &Value, width: usize) -> String {
    let mut out = String::new();
    write_value(&mut out, value, 0, width);
    out
}

fn write_value(out: &mut String, value: &Value, level: usize, width: usize) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::BigInt(digits) => out.push_str(digits),
        Value::Float(f) => {
            if f.is_nan() {
                out.push_str("NaN");
            } else if f.is_infinite() {
                out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" });
            } else {
                out.push_str(&pystr::float_repr(*f));
            }
        }
        Value::Str(s) => write_string(out, s),
        Value::List(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (n, v) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                newline(out, level + 1, width);
                write_value(out, v, level + 1, width);
            }
            newline(out, level, width);
            out.push(']');
        }
        Value::Dict(items) => {
            if items.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (n, (k, v)) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                newline(out, level + 1, width);
                write_string(out, k);
                out.push_str(": ");
                write_value(out, v, level + 1, width);
            }
            newline(out, level, width);
            out.push('}');
        }
    }
}

fn newline(out: &mut String, level: usize, width: usize) {
    out.push('\n');
    for _ in 0..level * width {
        out.push(' ');
    }
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            // `ensure_ascii` escapes everything outside SPACE..'~' (the regex `[^\ -~]`), so DEL (U+007F) is `\u007f`
            ' '..='\u{7e}' => out.push(c),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => {
                let v = c as u32 - 0x10000;
                out.push_str(&format!("\\u{:04x}\\u{:04x}", 0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF)));
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> Value {
        loads(text.as_bytes()).unwrap_or_else(|e| panic!("{text:?}: {e:?}"))
    }

    #[test]
    fn python_constants_and_big_integers_are_numbers() {
        assert!(matches!(ok("NaN"), Value::Float(f) if f.is_nan()));
        assert_eq!(ok("-Infinity"), Value::Float(f64::NEG_INFINITY));
        assert_eq!(ok("[Infinity]"), Value::List(vec![Value::Float(f64::INFINITY)]));
        assert_eq!(ok("123456789012345678901234567890"), Value::BigInt("123456789012345678901234567890".into()));
        assert_eq!(ok("-0"), Value::Int(0));
        assert_eq!(ok("1e400"), Value::Float(f64::INFINITY));
    }

    #[test]
    fn what_the_python_refuses_is_refused() {
        for bad in ["", " ", "{", "[1,]", "{\"a\":1,}", "01", "1.", "1e", "+1", "\u{feff}{}", "{} x", "'a'", "tru", "\"\u{1}\""] {
            assert!(loads(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert_eq!(loads(b"\xff"), Err(ParseError::Utf8));
        assert_eq!(loads(b"\"\\ud800\""), Err(ParseError::LoneSurrogate));
        // the reading a PAGE can write into stands each one in, as CPython holds it: a lone high surrogate does not swallow the escape after it
        let stand = |cp: u32| {
            let mut t = String::new();
            iris_verdict::standin::push(&mut t, cp);
            t
        };
        assert_eq!(loads_standin(b"\"a\\ud800b\""), Ok(Value::Str(format!("a{}b", stand(0xD800)))));
        assert_eq!(loads_standin(b"\"\\ud800\\u0041\""), Ok(Value::Str(format!("{}A", stand(0xD800)))));
        assert_eq!(loads_standin(b"\"\\udc80\""), Ok(Value::Str(stand(0xDC80))));
        assert_eq!(loads_standin(b"\"\\ud83d\\ude00\""), Ok(Value::Str("\u{1F600}".to_string())), "a real pair is the character");
        assert_eq!(loads_standin("\"\u{10FFFF}\"".as_bytes()), Ok(Value::Str("\u{10FFFF}\u{10FFFF}".to_string())), "a real U+10FFFF is doubled");
        assert_eq!(loads_standin(b"\"\\udbff\\udfff\""), Ok(Value::Str("\u{10FFFF}\u{10FFFF}".to_string())));
        assert_eq!(loads(b"\"\\udbff\\udfff\""), Ok(Value::Str("\u{10FFFF}".to_string())), "the strict reading is unchanged");
        assert_eq!(loads(b"\"\\udc00\""), Err(ParseError::LoneSurrogate));
        let long = "1".repeat(INT_DIGIT_LIMIT + 1);
        assert_eq!(loads(long.as_bytes()), Err(ParseError::IntegerTooLong));
        assert!(loads("1".repeat(INT_DIGIT_LIMIT).as_bytes()).is_ok());
        let deep = "[".repeat(MAX_DEPTH + 1);
        assert_eq!(loads(deep.as_bytes()), Err(ParseError::Depth));
    }

    #[test]
    fn a_probes_text_is_read_as_the_decoder_that_made_it_left_it() {
        let stand = |cp: u32| {
            let mut t = String::new();
            iris_verdict::standin::push(&mut t, cp);
            t
        };
        // the escape a well-formed `JSON.stringify` writes for the half an emoji cut at a UTF-16 unit leaves
        assert_eq!(loads_probe(b"\"aaa\\ud83c\""), Ok(Value::Str(format!("aaa{}", stand(0xD83C)))));
        assert_eq!(loads_probe(b"[\"\\udc89\"]"), Ok(Value::List(vec![Value::Str(stand(0xDC89))])));
        assert_eq!(loads_probe(b"\"\\ud83c\\udf89\""), Ok(Value::Str("\u{1F389}".to_string())), "a real pair is the character");
        assert_eq!(loads_probe(b"{\"\\ud83c\": 1}"), Ok(Value::Dict(vec![(stand(0xD83C), Value::Int(1))])), "a key too");
        // text the CDP decoder already read is stand-in encoded; reading it again doubles nothing
        let sent = "\"[\\\"\u{10FFFF}\u{F0000}\\\"]\"";
        let Ok(Value::Str(text)) = loads_standin(sent.as_bytes()) else { panic!("the reply") };
        let Ok(Value::List(items)) = loads_probe(text.as_bytes()) else { panic!("the probe's text") };
        let Value::Str(page_text) = &items[0] else { panic!("a string") };
        assert_eq!(iris_verdict::standin::units(page_text), vec![iris_verdict::standin::Unit::Char('\u{10FFFF}'), iris_verdict::standin::Unit::Char('\u{F0000}')], "two characters, as the page wrote them");
        assert_eq!(iris_verdict::standin::len(page_text), 2);
        // the decoder run over the same text doubles it a second time: the reading this mode exists to avoid
        let Ok(Value::List(twice)) = loads_standin(text.as_bytes()) else { panic!("the text") };
        let Value::Str(twice) = &twice[0] else { panic!("a string") };
        assert_eq!(iris_verdict::standin::len(twice), 3);
        // an escape for U+10FFFF is a character nobody encoded, so it is doubled
        assert_eq!(loads_probe(b"\"\\udbff\\udfff\""), Ok(Value::Str("\u{10FFFF}\u{10FFFF}".to_string())));
        // and a stand-in pair already in the text stays a stand-in
        let pair = format!("\"x{}\"", stand(0xD800));
        assert_eq!(loads_probe(pair.as_bytes()), Ok(Value::Str(format!("x{}", stand(0xD800)))));
        assert_eq!(loads_probe(b"\"\\ud800"), Err(ParseError::Syntax));
    }

    #[test]
    fn a_surrogate_pair_combines_and_a_repeated_key_keeps_its_first_place() {
        assert_eq!(ok("\"\\ud83d\\ude00\""), Value::Str("\u{1f600}".into()));
        let v = ok("{\"a\":1,\"b\":2,\"a\":3}");
        assert_eq!(v, Value::Dict(vec![("a".into(), Value::Int(3)), ("b".into(), Value::Int(2))]));
    }

    #[test]
    fn a_repeated_key_keeps_its_first_place_on_both_sides_of_the_scan_limit_and_inside_nested_members() {
        // 40 members, a repeat of the 2nd (found by scan, before the map exists) and of the 30th (found by the map), each member a small object that repeats its own key
        let mut text = String::from("{");
        for n in 0..40 {
            text.push_str(&format!("\"k{n}\":{{\"x\":{n},\"x\":{},\"y\":[{n},{n}]}},", n + 100));
        }
        text.push_str("\"k1\":\"late\",\"k29\":\"later\"}");
        let Value::Dict(items) = ok(&text) else { panic!("not a dict") };
        assert_eq!(items.len(), 40);
        for (n, (k, v)) in items.iter().enumerate() {
            assert_eq!(*k, format!("k{n}"));
            match n {
                1 => assert_eq!(*v, Value::Str("late".into())),
                29 => assert_eq!(*v, Value::Str("later".into())),
                _ => {
                    let want = Value::Dict(vec![("x".into(), Value::Int(n as i64 + 100)), ("y".into(), Value::List(vec![Value::Int(n as i64), Value::Int(n as i64)]))]);
                    assert_eq!(*v, want);
                }
            }
        }
    }

    #[test]
    fn a_parsed_container_and_a_plain_string_hold_exactly_what_they_use() {
        let Value::List(items) = ok("[1,2,3,4,5,6,7,8,9,10,11]") else { panic!("not a list") };
        assert_eq!(items.capacity(), 11);
        let Value::Dict(pairs) = ok("{\"a\":1,\"b\":2,\"c\":3,\"d\":4,\"e\":5,\"f\":6,\"g\":7,\"h\":8,\"i\":9,\"j\":[[1,2,3],{\"p\":\"hello\"}]}") else { panic!("not a dict") };
        assert_eq!(pairs.capacity(), 10);
        let Some(Value::Str(s)) = pairs.iter().find_map(|(k, v)| (k == "j").then_some(v)).and_then(|v| match v { Value::List(l) => l.get(1), _ => None }).and_then(|d| d.get("p")) else { panic!("no string") };
        assert_eq!((s.as_str(), s.capacity()), ("hello", 5));
    }

    #[test]
    fn a_string_with_an_escape_a_control_character_or_a_plane_sixteen_scalar_still_reads_as_before() {
        assert_eq!(ok("\"caf\u{e9} \u{1f600} x\\ty\""), Value::Str("caf\u{e9} \u{1f600} x\ty".into()));
        assert_eq!(ok("\"a\\nb\""), Value::Str("a\nb".into()));
        assert_eq!(ok("\"\\\"\""), Value::Str("\"".into()));
        assert_eq!(loads(b"\"a\x01b\""), Err(ParseError::Syntax));
        assert_eq!(loads(b"\"abc"), Err(ParseError::Syntax));
        // U+10FFFF (first byte F4) is doubled in the stand-in reading, kept in the strict one: it must not take the plain copy
        let text = "\"a\u{10FFFF}b\"";
        assert_eq!(loads(text.as_bytes()), Ok(Value::Str("a\u{10FFFF}b".into())));
        assert_eq!(loads_standin(text.as_bytes()), Ok(Value::Str("a\u{10FFFF}\u{10FFFF}b".into())));
        assert_eq!(loads_probe(text.as_bytes()), Ok(Value::Str("a\u{10FFFF}b".into())));
    }

    #[test]
    fn the_writer_is_json_dump_with_indent_two() {
        let v = ok("{\"b\": [1, 2.5, {}, []], \"a\": \"caf\\u00e9 \\ud83d\\ude00 \\n\", \"n\": null}");
        let want = "{\n  \"b\": [\n    1,\n    2.5,\n    {},\n    []\n  ],\n  \"a\": \"caf\\u00e9 \\ud83d\\ude00 \\n\",\n  \"n\": null\n}";
        assert_eq!(dumps_indent2(&v), want);
        assert_eq!(dumps_indent2(&Value::Float(1e16)), "1e+16");
        assert_eq!(dumps_indent2(&Value::Float(f64::NAN)), "NaN");
        // DEL is not printable ASCII to `ensure_ascii`: `\u007f`, and `~` is the last character written as itself
        assert_eq!(dumps_indent2(&Value::Str("a\u{7f}~\u{80}".into())), "\"a\\u007f~\\u0080\"");
    }
}
