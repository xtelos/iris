//! The line on the wire: one JSON-RPC message per line, read as the frozen server reads it and written as `json.dumps` writes it.
//!
//! READ (`mcp_server._answer`, `_serve_fd`): the bytes of a line are decoded UTF-8 with `surrogateescape`, so an invalid byte is a lone surrogate, which valid
//! text cannot contain; `_answer_message` then refuses any message that holds one, rather than running it on arguments the client never wrote (U+FFFD would
//! be VALID JSON and would run). A Rust `String` cannot hold a lone surrogate, so the stand-in of `iris_verdict::standin` does ([`decode_line`]): an invalid
//! byte INSIDE a JSON string becomes the escape `\udcXX` before the scanner reads it, and one OUTSIDE a string is left as it is, which the scanner refuses as
//! the parse error the Python gives.
//!
//! WRITTEN: `json.dumps(resp)`, the default separators and `ensure_ascii`. Byte formatting may differ from the Python (D-4); the parsed reply may not.

use iris_script::pyjson::{self, LoadError};
use iris_verdict::{pystr, standin, Value};

/// Why a line is not a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Unreadable {
    /// Not JSON as the Python reads it (or nested past its recursion limit): `-32700`.
    NotJson,
}

/// The parsed line, with every byte of it accounted for.
pub fn parse_line(raw: &[u8]) -> Result<Value, Unreadable> {
    let fixed = escape_invalid_utf8(raw);
    match pyjson::loads_text(&fixed) {
        Ok(v) => Ok(v),
        Err(LoadError::Message(_) | LoadError::Recursion) => Err(Unreadable::NotJson),
    }
}

/// `raw.decode("utf-8", "surrogateescape")` as far as the JSON scanner can tell: each byte that is not part of a valid UTF-8 sequence, inside a string,
/// becomes the escape `\udcXX` (U+DC80 + the byte's high-bit value), which the scanner reads as the lone surrogate the Python would hold.
fn escape_invalid_utf8(raw: &[u8]) -> Vec<u8> {
    if std::str::from_utf8(raw).is_ok() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut in_string = false;
    let mut escaped = false;
    let mut rest = raw;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                push_scan(&mut out, valid.as_bytes(), &mut in_string, &mut escaped);
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                push_scan(&mut out, good, &mut in_string, &mut escaped);
                let n = e.error_len().unwrap_or(bad.len()).min(bad.len());
                for &b in &bad[..n] {
                    if in_string && !escaped {
                        out.extend_from_slice(format!("\\udc{:02x}", b).as_bytes());
                    } else {
                        out.push(b);
                    }
                }
                escaped = false;
                rest = &bad[n..];
            }
        }
    }
    out
}

fn push_scan(out: &mut Vec<u8>, chunk: &[u8], in_string: &mut bool, escaped: &mut bool) {
    for &b in chunk {
        if *in_string {
            if *escaped {
                *escaped = false;
            } else if b == b'\\' {
                *escaped = true;
            } else if b == b'"' {
                *in_string = false;
            }
        } else if b == b'"' {
            *in_string = true;
        }
        out.push(b);
    }
}

/// `_has_lone_surrogate`: does any string or key in `value` hold a lone surrogate (a stand-in pair)? Iterative, like the Python's.
#[must_use]
pub fn has_lone_surrogate(value: &Value) -> bool {
    let mut stack: Vec<&Value> = vec![value];
    let lone = |s: &str| standin::units(s).iter().any(|u| matches!(u, standin::Unit::Surrogate(_)));
    while let Some(item) = stack.pop() {
        match item {
            Value::Str(s) => {
                if s.contains(standin::MARK) && lone(s) {
                    return true;
                }
            }
            Value::Dict(pairs) => {
                for (k, v) in pairs {
                    if k.contains(standin::MARK) && lone(k) {
                        return true;
                    }
                    stack.push(v);
                }
            }
            Value::List(items) => stack.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Int(_) | Value::BigInt(_) | Value::Float(_) => {}
        }
    }
    false
}

/// `json.dumps(value)`: the default separators (`", "`, `": "`), `ensure_ascii`, keys in the order they hold, `NaN` and the infinities spelt as the Python spells them.
#[must_use]
pub fn dumps(v: &Value) -> String {
    let mut out = String::new();
    write(&mut out, v);
    out
}

fn write(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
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
        Value::Str(s) => {
            out.push('"');
            out.push_str(&pystr::json_inner(s, true));
            out.push('"');
        }
        Value::List(items) => {
            out.push('[');
            for (n, x) in items.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                write(out, x);
            }
            out.push(']');
        }
        Value::Dict(items) => {
            out.push('{');
            for (n, (k, x)) in items.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                out.push('"');
                out.push_str(&pystr::json_inner(k, true));
                out.push_str("\": ");
                write(out, x);
            }
            out.push('}');
        }
    }
}

/// The JSON-RPC error envelope (`_error_envelope`).
#[must_use]
pub fn error_envelope(id: &Value, code: i64, message: &str) -> Value {
    Value::dict(vec![
        ("jsonrpc".to_string(), Value::Str("2.0".to_string())),
        ("id".to_string(), id.clone()),
        ("error".to_string(), Value::dict(vec![("code".to_string(), Value::Int(code)), ("message".to_string(), Value::Str(message.to_string()))])),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_valid_line_parses_as_python_reads_it() {
        let v = parse_line(br#"{"jsonrpc":"2.0","id":1,"method":"ping","x":NaN}"#).unwrap();
        assert_eq!(v.get("id"), Some(&Value::Int(1)));
        assert!(matches!(v.get("x"), Some(Value::Float(f)) if f.is_nan()));
    }

    #[test]
    fn an_invalid_byte_in_a_string_is_a_lone_surrogate_and_outside_one_is_a_parse_error() {
        let inside = parse_line(b"{\"method\":\"ping\",\"id\":3,\"params\":{\"a\":\"x\xffy\"}}").unwrap();
        assert!(has_lone_surrogate(&inside), "the byte must not become U+FFFD, which would run");
        assert_eq!(inside.get("id"), Some(&Value::Int(3)));
        assert_eq!(parse_line(b"{\"id\":1,\"method\":\xff}"), Err(Unreadable::NotJson));
        assert!(!has_lone_surrogate(&parse_line("{\"a\":\"caf\\u00e9\"}".as_bytes()).unwrap()));
        assert!(has_lone_surrogate(&parse_line(br#"{"a":"\udc80"}"#).unwrap()), "the JSON escape of a lone surrogate is the same refusal");
        // a real U+10FFFF is the character, never a forged stand-in
        assert!(!has_lone_surrogate(&parse_line("{\"a\":\"\u{10FFFF}\u{F0000}\"}".as_bytes()).unwrap()));
    }

    #[test]
    fn a_line_nested_past_the_decoders_limit_is_not_json() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(parse_line(deep.as_bytes()), Err(Unreadable::NotJson));
    }

    #[test]
    fn dumps_is_json_dumps() {
        let v = Value::dict(vec![
            ("a".to_string(), Value::List(vec![Value::Int(1), Value::Float(1.5), Value::Null, Value::Bool(true)])),
            ("é\n".to_string(), Value::Str("\u{1F600}".to_string())),
            ("nan".to_string(), Value::Float(f64::NAN)),
        ]);
        assert_eq!(dumps(&v), "{\"a\": [1, 1.5, null, true], \"\\u00e9\\n\": \"\\ud83d\\ude00\", \"nan\": NaN}");
    }
}
