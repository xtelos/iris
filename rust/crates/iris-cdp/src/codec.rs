//! `Value` in and out: the typed decoders the generated types call, and the compact JSON writer a CDP message is sent in.
//!
//! Reading is `iris_state::json::loads` (one parser for the registries and for CDP). Writing is here because the registries'
//! writer is `json.dump(indent=2)` and a CDP message is one NUL-terminated line. A non-finite number is REFUSED at the writer
//! (`NaN` and `Infinity` are not JSON, and Chrome would answer a parse error for the whole message), so a clamp that forgot
//! `isfinite` surfaces as a named error at the door, never as a half-sent frame (SPEC I-11).

use std::fmt;

pub use iris_verdict::Value;

use iris_verdict::pystr;

/// Why a typed decode refused an answer. Always names the field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// A required field is absent or `null`.
    Missing { ctx: String, field: String },
    /// A field has the wrong JSON type.
    Wrong { ctx: String, wanted: &'static str },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Missing { ctx, field } => write!(f, "{ctx}: required field `{field}` is missing"),
            DecodeError::Wrong { ctx, wanted } => write!(f, "{ctx}: expected {wanted}"),
        }
    }
}

impl std::error::Error for DecodeError {}

fn wrong(ctx: &str, wanted: &'static str) -> DecodeError {
    DecodeError::Wrong { ctx: ctx.to_string(), wanted }
}

/// The value must be an object.
pub fn object<'a>(v: &'a Value, ctx: &str) -> Result<&'a [(String, Value)], DecodeError> {
    match v {
        Value::Dict(items) => Ok(items),
        _ => Err(wrong(ctx, "an object")),
    }
}

/// A required field. `null` counts as absent.
pub fn req<'a>(v: &'a Value, key: &str, ctx: &str) -> Result<&'a Value, DecodeError> {
    opt(v, key).ok_or_else(|| DecodeError::Missing { ctx: ctx.to_string(), field: key.to_string() })
}

/// An optional field: absent and `null` are both `None`.
pub fn opt<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v.get(key) {
        None | Some(Value::Null) => None,
        Some(x) => Some(x),
    }
}

pub fn string(v: &Value, ctx: &str) -> Result<String, DecodeError> {
    v.as_str().map(str::to_string).ok_or_else(|| wrong(ctx, "a string"))
}

pub fn int(v: &Value, ctx: &str) -> Result<i64, DecodeError> {
    match v {
        Value::Int(n) => Ok(*n),
        // Chrome writes an integral number as `5` and, for a few fields it computes in floating point, as `5.0`
        Value::Float(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e15 => Ok(*f as i64),
        _ => Err(wrong(ctx, "an integer")),
    }
}

pub fn num(v: &Value, ctx: &str) -> Result<f64, DecodeError> {
    match v {
        Value::Int(n) => Ok(*n as f64),
        Value::Float(f) => Ok(*f),
        _ => Err(wrong(ctx, "a number")),
    }
}

pub fn boolean(v: &Value, ctx: &str) -> Result<bool, DecodeError> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(wrong(ctx, "a boolean")),
    }
}

pub fn list<'a>(v: &'a Value, ctx: &str) -> Result<&'a [Value], DecodeError> {
    match v {
        Value::List(items) => Ok(items),
        _ => Err(wrong(ctx, "an array")),
    }
}

/// `{k: v, ...}` from pairs, in the order given.
#[must_use]
pub fn dict(pairs: Vec<(&str, Value)>) -> Value {
    Value::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// Why a value cannot be written as one JSON message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeError(pub String);

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for EncodeError {}

/// One compact JSON document, no trailing NUL.
pub fn to_bytes(value: &Value) -> Result<Vec<u8>, EncodeError> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out.into_bytes())
}

fn write_value(out: &mut String, value: &Value) -> Result<(), EncodeError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::BigInt(digits) => out.push_str(digits),
        Value::Float(f) if !f.is_finite() => return Err(EncodeError(format!("a non-finite number ({f}) is not JSON and was not sent"))),
        Value::Float(f) => out.push_str(&pystr::float_repr(*f)),
        Value::Str(s) => {
            out.push('"');
            out.push_str(&pystr::json_inner(s, false));
            out.push('"');
        }
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item)?;
            }
            out.push(']');
        }
        Value::Dict(items) => {
            out.push('{');
            for (i, (k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&pystr::json_inner(k, false));
                out.push_str("\":");
                write_value(out, v)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_compact_json_and_round_trips() {
        let v = dict(vec![("id", Value::Int(7)), ("method", Value::Str("A.b".into())), ("params", dict(vec![("s", Value::Str("q\"\n\u{1}é".into())), ("l", Value::List(vec![Value::Float(1.5), Value::Null, Value::Bool(true)]))]))]);
        let bytes = to_bytes(&v).unwrap();
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), "{\"id\":7,\"method\":\"A.b\",\"params\":{\"s\":\"q\\\"\\n\\u0001é\",\"l\":[1.5,null,true]}}");
        assert_eq!(iris_state::json::loads(&bytes).unwrap(), v);
    }

    #[test]
    fn a_non_finite_number_is_refused_and_never_written() {
        for f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(to_bytes(&dict(vec![("x", Value::List(vec![Value::Float(f)]))])).is_err());
        }
    }

    #[test]
    fn decoders_name_the_field_and_treat_null_as_absent() {
        let v = dict(vec![("a", Value::Null), ("n", Value::Float(5.0)), ("s", Value::Int(1))]);
        assert!(matches!(req(&v, "a", "T"), Err(DecodeError::Missing { .. })));
        assert!(opt(&v, "a").is_none());
        assert_eq!(int(req(&v, "n", "T").unwrap(), "T.n"), Ok(5));
        assert_eq!(string(req(&v, "s", "T").unwrap(), "T.s"), Err(DecodeError::Wrong { ctx: "T.s".into(), wanted: "a string" }));
        assert!(int(&Value::Float(5.5), "x").is_err());
    }
}
