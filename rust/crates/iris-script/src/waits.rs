//! `waits.parse` and `waits.parse_navigate` in their STRICT form (the static validator's and the CLI's): the closed shapes of a `wait`
//! step and a `navigate` step, judged before a browser opens. A screenplay's own keys ride along as `extra`.

use iris_verdict::numeric::is_finite_number;
use iris_verdict::Value;

use crate::presence;
use crate::pyrepr::{has_edge_space, is_blank, plen, printable, repr_or_big, str_repr, type_name};

const STATES: &[&str] = &["visible", "hidden", "enabled", "disabled"];
const PRESENCE: &[&str] = &["present", "absent"];
const URLS: &[&str] = &["url", "url-prefix"];
const NETWORK: &str = "network-idle";
const WAIT_KEYS: &[&str] = &["kind", "until", "locator", "text", "url", "idle_ms", "timeout", "at"];
const NAVIGATE_KEYS: &[&str] = &["kind", "url", "timeout", "at"];
const DEFAULT_TIMEOUT: f64 = 5.0;
const MAX_TIMEOUT: f64 = 120.0;
const NAVIGATE_TIMEOUT: f64 = 30.0;
const IDLE_MIN: i64 = 50;
const IDLE_MAX: i64 = 5000;
const URL_MAX: usize = 2048;

fn until_words() -> String {
    let mut all: Vec<&str> = Vec::new();
    all.extend(STATES);
    all.extend(PRESENCE);
    all.extend(URLS);
    all.push(NETWORK);
    all.join(", ")
}

fn is_number(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::BigInt(_) | Value::Float(_) | Value::Bool(_))
}

fn num_f64(v: &Value) -> f64 {
    match v {
        Value::Int(n) => *n as f64,
        Value::BigInt(d) => d.parse().unwrap_or(f64::INFINITY),
        Value::Float(f) => *f,
        _ => f64::NAN,
    }
}

/// `%g` of a whole-number float like 120.0 is `120`; `%s` of it is `120.0`. The sentence uses `%s`.
fn s_of_f64(x: f64) -> String {
    iris_verdict::pystr::float_repr(x)
}

fn timeout(raw: Option<&Value>, _default: f64) -> Result<(), String> {
    let Some(raw) = raw else { return Ok(()) };
    if matches!(raw, Value::Null) {
        return Ok(());
    }
    if !is_finite_number(raw) {
        let shown = if is_number(raw) { repr_or_big(raw) } else { str_repr(type_name(raw)) };
        return Err(format!("timeout must be a finite number of seconds, got {shown}"));
    }
    let n = num_f64(raw);
    if !(0.0..=MAX_TIMEOUT).contains(&n) {
        return Err(format!("timeout must be between 0 and {} seconds, got {}", s_of_f64(MAX_TIMEOUT), repr_or_big(raw)));
    }
    Ok(())
}

fn idle(raw: Option<&Value>) -> Result<(), String> {
    let Some(raw) = raw else { return Ok(()) };
    if matches!(raw, Value::Null) {
        return Ok(());
    }
    let whole = match raw {
        Value::Int(_) | Value::BigInt(_) => true,
        Value::Float(f) => f.is_finite() && f.fract() == 0.0,
        _ => false,
    };
    if matches!(raw, Value::Bool(_)) || !is_finite_number(raw) || !whole {
        let shown = if is_number(raw) { repr_or_big(raw) } else { str_repr(type_name(raw)) };
        return Err(format!("idle_ms must be a whole number of milliseconds, got {shown}"));
    }
    let n = num_f64(raw);
    if !((IDLE_MIN as f64)..=(IDLE_MAX as f64)).contains(&n) {
        return Err(format!("idle_ms must be between {IDLE_MIN} and {IDLE_MAX}, got {}", repr_or_big(raw)));
    }
    Ok(())
}

/// `_TOKEN.search(raw)`: `\{\{[^}]*\}\}`.
fn has_token(s: &str) -> bool {
    let mut from = 0;
    while let Some(at) = s[from..].find("{{") {
        let start = from + at;
        let rest = &s[start + 2..];
        if let Some(close) = rest.find('}') {
            if rest[close..].starts_with("}}") {
                return true;
            }
        }
        from = start + 1;
    }
    false
}

fn url_text(raw: &Value, what: &str) -> Result<(), String> {
    let Value::Str(s) = raw else { return Err(format!("{what} must be text, got {}", type_name(raw))) };
    if is_blank(s) {
        return Err(format!("{what} is empty"));
    }
    if plen(s) > URL_MAX {
        return Err(format!("{what} is {} characters; the limit is {URL_MAX}", plen(s)));
    }
    if printable(s, None) != *s {
        return Err(format!("{what} carries a control, line-break or bidi character; write the plain url"));
    }
    if has_token(s) {
        return Err(format!(
            "{what} carries a {{{{...}}}} token, which iris never substitutes into a url (a credential in a url would be logged and sent as a plain request)"
        ));
    }
    Ok(())
}

/// `_CREDENTIAL.search(value)`: `\{\{(?:user|pass)\}\}`.
fn has_credential(s: &str) -> bool {
    s.contains("{{user}}") || s.contains("{{pass}}")
}

fn no_credential(value: Option<&Value>, what: &str) -> Result<(), String> {
    if let Some(Value::Str(s)) = value {
        if has_credential(s) {
            return Err(format!(
                "{what} carries a sign-in placeholder, which iris substitutes only into a `value` or `expected`; a wait for it would wait for the literal braces"
            ));
        }
    }
    Ok(())
}

fn unknown(items: &[(String, Value)], allowed: &[&str], extra: &[&str], what: &str) -> Result<(), String> {
    let mut bad: Vec<&String> = items.iter().map(|(k, _)| k).filter(|k| !allowed.contains(&k.as_str()) && !extra.contains(&k.as_str())).collect();
    if bad.is_empty() {
        return Ok(());
    }
    bad.sort_by_key(|k| iris_session::pyprint::sort_key(k));
    let shown: Vec<String> = bad.iter().map(|k| str_repr(&printable(k, Some(40)))).collect();
    let takes: Vec<&str> = allowed.iter().copied().filter(|k| !matches!(*k, "kind" | "at")).collect();
    Err(format!("{what} has unknown key(s) {}; it takes {}", shown.join(", "), takes.join(", ")))
}

/// `waits.parse(raw, strict=True, extra)`: `Ok` when the step is a wait iris can run, else the sentence.
pub fn parse(raw: &Value, extra: &[&str]) -> Result<(), String> {
    let Value::Dict(items) = raw else { return Err(format!("a wait step must be an object, got {}", type_name(raw))) };
    unknown(items, WAIT_KEYS, extra, "a wait step")?;
    let get = |k: &str| items.iter().find(|(key, _)| key == k).map(|(_, v)| v).filter(|v| !matches!(v, Value::Null));
    let until_v = raw.get("until");
    let until = match until_v {
        Some(Value::Str(u)) if until_words().split(", ").any(|w| w == u) => u.as_str(),
        other => {
            let shown = match other {
                Some(Value::Str(s)) => str_repr(s),
                Some(v) => str_repr(type_name(v)),
                None => str_repr("NoneType"),
            };
            return Err(format!("a wait needs `until`, one of {}; got {shown}", until_words()));
        }
    };
    let given: Vec<&str> = ["locator", "text", "url", "idle_ms"].into_iter().filter(|k| get(k).is_some()).collect();
    let in_presence = PRESENCE.contains(&until);
    if in_presence && given.contains(&"locator") && given.contains(&"text") {
        return Err("name a locator OR a text, not both".to_string());
    }
    if STATES.contains(&until) || (in_presence && given.contains(&"locator")) {
        if !given.contains(&"locator") {
            return Err(format!("`until: {until}` needs a `locator` {{role, name[, nth]}}"));
        }
        let mut loc = get("locator").cloned().unwrap_or(Value::Null);
        if let Value::Dict(pairs) = &mut loc {
            pairs.retain(|(k, v)| !(k == "nth" && matches!(v, Value::Null)));
        }
        let spec = presence::parse(&loc, "wait locator", true)?;
        if spec.get("text").is_some() {
            return Err("a wait locator is {role, name[, nth]}; for page text write `text`".to_string());
        }
        no_credential(spec.get("name"), "wait locator name")?;
    } else if in_presence {
        if !given.contains(&"text") {
            return Err(format!("`until: {until}` needs a `locator` {{role, name[, nth]}} or a `text`"));
        }
        let spec = presence::parse(&Value::Dict(vec![("text".to_string(), get("text").cloned().unwrap_or(Value::Null))]), "wait text", false)?;
        no_credential(spec.get("text"), "wait text")?;
    } else if URLS.contains(&until) {
        if !given.contains(&"url") {
            return Err(format!("`until: {until}` needs a `url`"));
        }
        url_text(get("url").unwrap_or(&Value::Null), "wait url")?;
    } else {
        idle(get("idle_ms"))?;
    }
    let applies = |key: &str| match key {
        "locator" => STATES.contains(&until) || (in_presence && given.contains(&"locator")),
        "text" => in_presence && !given.contains(&"locator"),
        "url" => URLS.contains(&until),
        _ => until == NETWORK,
    };
    let mut present: Vec<&str> = given.clone();
    present.sort_unstable();
    for key in present {
        if !applies(key) {
            return Err(format!("`{key}` does not belong to `until: {until}`"));
        }
    }
    timeout(get("timeout"), DEFAULT_TIMEOUT)
}

/// `waits.parse_navigate(raw, strict=True, extra)`.
pub fn parse_navigate(raw: &Value, extra: &[&str]) -> Result<(), String> {
    let Value::Dict(items) = raw else { return Err(format!("a navigate step must be an object, got {}", type_name(raw))) };
    unknown(items, NAVIGATE_KEYS, extra, "a navigate step")?;
    match raw.get("url") {
        None | Some(Value::Null) => return Err("a navigate step needs a `url`".to_string()),
        Some(url) => url_text(url, "navigate url")?,
    }
    let t = items.iter().find(|(k, _)| k == "timeout").map(|(_, v)| v).filter(|v| !matches!(v, Value::Null));
    timeout(t, NAVIGATE_TIMEOUT)
}

#[allow(dead_code)]
fn _edge(s: &str) -> bool {
    has_edge_space(s)
}
