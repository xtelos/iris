//! `Value`: the JSON-shaped tree a result is, as far as this crate reads one.
//!
//! The Python walks plain `dict`, `list`, `str`, `int`, `float`, `bool` and `None`. This is the same set, with two
//! deliberate shapes:
//!
//! * a dict is an ORDERED list of pairs (a Python dict keeps insertion order, and an answer that is printed or
//!   compared must keep it), and `insert` replaces in place, as `d[k] = v` does;
//! * an integer past `i64` is `BigInt`, a decimal string. JSON carries arbitrary-precision integers and the Python
//!   reads them exactly (`10**400` is a legal value that `float()` cannot hold), so a numeric door must be able to
//!   SEE one, and refuse it, instead of being handed a rounded float.
//!
//! There is no tuple: JSON has none, and the Python's `scrub_deep` keeps a tuple a tuple only because Python has one.
//! There is no `Default`: an absent value is `Null`, said out loud.

/// One JSON-shaped value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// `None`, JSON `null`.
    Null,
    /// A bool. NOT a number, anywhere in this crate: `True` is an `int` in Python and a caller who sent `true` for a
    /// number sent the wrong thing.
    Bool(bool),
    /// An integer that fits `i64`.
    Int(i64),
    /// An integer that does not fit `i64`, as canonical decimal text (an optional `-`, no leading zeros).
    BigInt(String),
    /// A float. Any `f64`, `NaN` and the infinities included: a value from a caller is what it is until a numeric
    /// door judges it.
    Float(f64),
    /// A string.
    Str(String),
    /// A list.
    List(Vec<Value>),
    /// A dict, in insertion order. Keys are unique (build one with [`Value::dict`] or [`Value::insert`]).
    Dict(Vec<(String, Value)>),
}

impl Value {
    /// An integer from decimal text: `Int` when it fits, else `BigInt`. `None` when the text is not a decimal integer.
    #[must_use]
    pub fn int_from_decimal(text: &str) -> Option<Value> {
        let (neg, digits) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let trimmed = digits.trim_start_matches('0');
        let trimmed = if trimmed.is_empty() { "0" } else { trimmed };
        let canonical = if neg && trimmed != "0" { format!("-{trimmed}") } else { trimmed.to_string() };
        match canonical.parse::<i64>() {
            Ok(n) => Some(Value::Int(n)),
            Err(_) => Some(Value::BigInt(canonical)),
        }
    }

    /// A dict from pairs; a repeated key keeps its first position and takes its last value (a Python dict literal).
    #[must_use]
    pub fn dict(pairs: Vec<(String, Value)>) -> Value {
        let mut out = Value::Dict(Vec::new());
        for (k, v) in pairs {
            out.insert(&k, v);
        }
        out
    }

    /// `d[key] = value` on a dict (a no-op on anything else): replaces in place, or appends.
    pub fn insert(&mut self, key: &str, value: Value) {
        if let Value::Dict(items) = self {
            match items.iter_mut().find(|(k, _)| k == key) {
                Some(slot) => slot.1 = value,
                None => items.push((key.to_string(), value)),
            }
        }
    }

    /// `d.pop(key, None)` on a dict: the value taken out, in no particular other effect on the order of the rest.
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        if let Value::Dict(items) = self {
            let at = items.iter().position(|(k, _)| k == key)?;
            return Some(items.remove(at).1);
        }
        None
    }

    /// `d.get(key)` on a dict; `None` on a missing key or on anything that is not a dict.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, when this is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Whether this is a dict, a list: a container a walk descends into.
    #[must_use]
    pub fn is_container(&self) -> bool {
        matches!(self, Value::List(_) | Value::Dict(_))
    }
}
