//! Python's `repr`, `len` and `json.dumps(indent=2)` for a JSON-shaped value whose strings may hold a LONE SURROGATE.
//!
//! A flow document is a file a person wrote and `json.loads` reads `"\ud800"` as a lone surrogate, which a Rust `String` cannot hold.
//! `iris_session::pyprint` stands each one in as two characters (U+10FFFF, then U+F0000 plus the offset from U+D800), and doubles a
//! REAL U+10FFFF, so a marker followed by a plane-15 character is always a stand-in. Every function here reads that encoding, so
//! a `%r` of a key or a step kind prints `'\ud800'` as the Python does, `len` counts one character, and a JSON dump writes `\ud800`.

use iris_session::pyprint;
use iris_verdict::pystr;
use iris_verdict::Value;

use iris_verdict::standin::{BASE, MARK};

/// One piece of a stand-in string: a run of real text, or the code point of a lone surrogate.
pub enum Piece {
    Text(String),
    Surrogate(u32),
}

/// Split a string into its real text and its lone surrogates.
#[must_use]
pub fn pieces(s: &str) -> Vec<Piece> {
    let chars: Vec<char> = s.chars().collect();
    let mut out: Vec<Piece> = Vec::new();
    let mut run = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == MARK {
            match chars.get(i + 1) {
                Some(&n) if (BASE..BASE + 0x800).contains(&(n as u32)) => {
                    if !run.is_empty() {
                        out.push(Piece::Text(std::mem::take(&mut run)));
                    }
                    out.push(Piece::Surrogate(0xD800 + (n as u32 - BASE)));
                    i += 2;
                    continue;
                }
                Some(&MARK) => {
                    run.push(MARK);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        run.push(c);
        i += 1;
    }
    if !run.is_empty() {
        out.push(Piece::Text(run));
    }
    out
}

/// `len(s)`: a stand-in pair is one character, a doubled marker is one.
#[must_use]
pub fn plen(s: &str) -> usize {
    pieces(s).iter().map(|p| match p {
        Piece::Text(t) => t.chars().count(),
        Piece::Surrogate(_) => 1,
    }).sum()
}

/// `s.strip()` for a stand-in string (Unicode whitespace at both ends; a surrogate is never whitespace).
#[must_use]
pub fn is_blank(s: &str) -> bool {
    pieces(s).iter().all(|p| matches!(p, Piece::Text(t) if t.chars().all(pystr::is_space)))
}

/// `s != s.strip()`.
#[must_use]
pub fn has_edge_space(s: &str) -> bool {
    let ps = pieces(s);
    let edge = |p: Option<&Piece>, front: bool| match p {
        Some(Piece::Text(t)) => {
            let c = if front { t.chars().next() } else { t.chars().next_back() };
            c.is_some_and(pystr::is_space)
        }
        _ => false,
    };
    edge(ps.first(), true) || edge(ps.last(), false)
}

/// `repr(s)`.
#[must_use]
pub fn str_repr(s: &str) -> String {
    let ps = pieces(s);
    if ps.iter().all(|p| matches!(p, Piece::Text(_))) {
        return pystr::str_repr(&ps.iter().map(|p| if let Piece::Text(t) = p { t.as_str() } else { "" }).collect::<String>());
    }
    let real: String = ps.iter().filter_map(|p| if let Piece::Text(t) = p { Some(t.as_str()) } else { None }).collect();
    let quote = if real.contains('\'') && !real.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for p in &ps {
        match p {
            Piece::Text(t) => {
                for c in t.chars() {
                    if c == quote {
                        out.push('\\');
                        out.push(c);
                    } else if c == '\'' || c == '"' {
                        out.push(c);
                    } else {
                        out.push_str(&pystr::str_repr_inner(&c.to_string()));
                    }
                }
            }
            Piece::Surrogate(cp) => out.push_str(&format!("\\u{cp:04x}")),
        }
    }
    out.push(quote);
    out
}

/// `repr(value)` of a JSON-shaped value; `None` where Python refuses to print (an integer past its digit limit).
#[must_use]
pub fn repr(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("None".to_string()),
        Value::Bool(true) => Some("True".to_string()),
        Value::Bool(false) => Some("False".to_string()),
        Value::Int(n) => Some(n.to_string()),
        Value::BigInt(digits) => {
            let n = digits.trim_start_matches('-').len();
            (n <= 4300).then(|| digits.clone())
        }
        Value::Float(f) => Some(pystr::float_repr(*f)),
        Value::Str(s) => Some(str_repr(s)),
        Value::List(rows) => {
            let parts: Option<Vec<String>> = rows.iter().map(repr).collect();
            parts.map(|p| format!("[{}]", p.join(", ")))
        }
        Value::Dict(items) => {
            let parts: Option<Vec<String>> = items.iter().map(|(k, v)| repr(v).map(|r| format!("{}: {}", str_repr(k), r))).collect();
            parts.map(|p| format!("{{{}}}", p.join(", ")))
        }
    }
}

/// `repr(value)`, or the sentence a caller prints for a number too large to print.
#[must_use]
pub fn repr_or_big(value: &Value) -> String {
    repr(value).unwrap_or_else(|| "<too large to print>".to_string())
}

/// `str(value)` (`%s`): a string as it is, anything else as its repr.
#[must_use]
pub fn str_of(value: &Value) -> String {
    match value {
        Value::Str(s) => s.clone(),
        other => repr_or_big(other),
    }
}

/// `type(value).__name__`.
#[must_use]
pub fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Int(_) | Value::BigInt(_) => "int",
        Value::Float(_) => "float",
        Value::Str(_) => "str",
        Value::List(_) => "list",
        Value::Dict(_) => "dict",
    }
}

fn json_string(out: &mut String, s: &str) {
    out.push('"');
    for p in pieces(s) {
        match p {
            Piece::Text(t) => out.push_str(&pystr::json_inner(&t, true)),
            Piece::Surrogate(cp) => out.push_str(&format!("\\u{cp:04x}")),
        }
    }
    out.push('"');
}

fn dump(out: &mut String, value: &Value, level: usize) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::BigInt(d) => out.push_str(d),
        Value::Float(f) => {
            if f.is_nan() {
                out.push_str("NaN");
            } else if f.is_infinite() {
                out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" });
            } else {
                out.push_str(&pystr::float_repr(*f));
            }
        }
        Value::Str(s) => json_string(out, s),
        Value::List(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&" ".repeat(2 * (level + 1)));
                dump(out, v, level + 1);
            }
            out.push('\n');
            out.push_str(&" ".repeat(2 * level));
            out.push(']');
        }
        Value::Dict(items) => {
            if items.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&" ".repeat(2 * (level + 1)));
                json_string(out, k);
                out.push_str(": ");
                dump(out, v, level + 1);
            }
            out.push('\n');
            out.push_str(&" ".repeat(2 * level));
            out.push('}');
        }
    }
}

fn dump_flat(out: &mut String, value: &Value) {
    match value {
        Value::List(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dump_flat(out, v);
            }
            out.push(']');
        }
        Value::Dict(items) => {
            out.push('{');
            for (i, (k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                json_string(out, k);
                out.push_str(": ");
                dump_flat(out, v);
            }
            out.push('}');
        }
        scalar => dump(out, scalar, 0),
    }
}

/// `json.dumps(value)`: the default separators (`, ` and `: `), `ensure_ascii`, keys in insertion order, a lone surrogate as `\ud800`, `NaN` and the infinities as the Python writes them.
#[must_use]
pub fn dumps(value: &Value) -> String {
    let mut out = String::new();
    dump_flat(&mut out, value);
    out
}

/// `json.dumps(value, indent=2)`: `ensure_ascii`, keys in insertion order, a lone surrogate as `\ud800`.
#[must_use]
pub fn dumps_indent2(value: &Value) -> String {
    let mut out = String::new();
    dump(&mut out, value, 0);
    out
}

/// What a lone surrogate prints as: `text.printable`, bounded, for a stand-in string.
#[must_use]
pub fn printable(s: &str, limit: Option<usize>) -> String {
    pyprint::printable(s, limit).into_string()
}

/// `sys.stdout.write` after `cli._printable`: `encode("utf-8", "replace")`, so a lone surrogate prints as `?`.
#[must_use]
pub fn for_stdout(s: &str) -> String {
    pieces(s).into_iter().map(|p| match p {
        Piece::Text(t) => t,
        Piece::Surrogate(_) => "?".to_string(),
    }).collect()
}

#[cfg(test)]
mod dumps_tests {
    use super::*;

    #[test]
    fn dumps_is_the_pythons_default_json_dumps() {
        let v = Value::dict(vec![
            ("a".to_string(), Value::List(vec![Value::Int(1), Value::Str("\u{e9}\n".to_string()), Value::Null, Value::Bool(true), Value::Float(1.5)])),
            ("b".to_string(), Value::dict(vec![])),
            ("c".to_string(), Value::List(vec![])),
        ]);
        // json.dumps({"a": [1, "\u00e9\n", None, True, 1.5], "b": {}, "c": []})
        assert_eq!(dumps(&v), "{\"a\": [1, \"\\u00e9\\n\", null, true, 1.5], \"b\": {}, \"c\": []}");
    }

    #[test]
    fn dumps_escapes_a_key_as_it_escapes_a_value() {
        let v = Value::dict(vec![("k\"\u{1f600}".to_string(), Value::Str("\u{1}".to_string()))]);
        assert_eq!(dumps(&v), "{\"k\\\"\\ud83d\\ude00\": \"\\u0001\"}");
    }
}
