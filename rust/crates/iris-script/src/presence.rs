//! `presence.parse`: the closed shape of a readiness or wait condition, `{role, name[, nth]}` or `{text}`, judged before a browser
//! opens. The wait step of a flow reads it with `loose` (a name mode and a role list); a profile's `ready` does not.

use iris_session::shipped::{MAX_NAME, MAX_NTH, MAX_TEXT, READABLE_ROLES};
use iris_verdict::Value;

use crate::locators;
use crate::pyrepr::{has_edge_space, is_blank, plen, printable, repr_or_big, str_repr, type_name};

/// A refusal's sentence (`SpecError`).
pub type SpecError = String;

fn printable_text(value: &Value, what: &str, limit: usize) -> Result<String, SpecError> {
    let Value::Str(s) = value else {
        return Err(format!("{what} must be a string, got {}", type_name(value)));
    };
    if is_blank(s) {
        return Err(format!("{what} is empty. An empty {what} matches everything, which is no condition at all."));
    }
    if plen(s) > limit {
        return Err(format!("{what} is {} characters; the limit is {limit}", plen(s)));
    }
    if printable(s, None) != *s {
        return Err(format!("{what} carries a control, line-break or bidi character; write the plain visible text"));
    }
    Ok(s.clone())
}

/// `parse(raw, label, loose)`: the canonical spec for `raw`, or the sentence that refuses it.
pub fn parse(raw: &Value, label: &str, loose: bool) -> Result<Value, SpecError> {
    let Value::Dict(items) = raw else {
        return Err(format!("{label} must be {{role, name[, nth]}} or {{text}}, got {}", type_name(raw)));
    };
    if items.is_empty() {
        return Err(format!("{label} is empty; name a role and name, or a text"));
    }
    let has = |k: &str| items.iter().any(|(key, _)| key == k);
    let shape_role = has("role") || has("name") || has("nth") || (loose && has("name_mode"));
    let shape_text = has("text");
    if shape_role && shape_text {
        return Err(format!("{label} names both a role/name and a text; declare one condition, not two"));
    }
    let allowed: &[&str] = if loose { &["role", "name", "nth", "name_mode", "text"] } else { &["role", "name", "nth", "text"] };
    let mut unknown: Vec<&String> = items.iter().map(|(k, _)| k).filter(|k| !allowed.contains(&k.as_str())).collect();
    unknown.sort_by_key(|k| iris_session::pyprint::sort_key(k));
    if !unknown.is_empty() {
        let shown: Vec<String> = unknown.iter().map(|k| str_repr(k)).collect();
        return Err(format!("{label} has unknown key(s) {}; the keys are role, name, nth, or text", shown.join(", ")));
    }
    let get = |k: &str| items.iter().find(|(key, _)| key == k).map(|(_, v)| v);
    if shape_text {
        let text = printable_text(get("text").unwrap_or(&Value::Null), &format!("{label} text"), MAX_TEXT)?;
        return Ok(Value::Dict(vec![("text".to_string(), Value::Str(text))]));
    }
    let (Some(raw_role), Some(raw_name)) = (get("role"), get("name")) else {
        return Err(format!("{label} needs both a role and a name (a role alone matches every control of that kind); or use {{text}}"));
    };
    let role = if loose { locators::canonical_role(raw_role) } else { raw_role.clone() };
    match &role {
        Value::List(roles) if loose => {
            if let Some(bad) = locators::roles_problem(roles) {
                return Err(format!("{label} role: {bad}"));
            }
        }
        Value::Str(r) if READABLE_ROLES.contains(&r.as_str()) => {}
        other => {
            let shown = match other {
                Value::Str(s) => s.clone(),
                v => repr_or_big(v),
            };
            return Err(format!(
                "{label} role {} is not one iris reads. It reads actionable and landmark roles ({}, ...); for rendered prose declare {{text}}",
                str_repr(&printable(&shown, Some(40))),
                locators::first_roles()
            ));
        }
    }
    let name = printable_text(raw_name, &format!("{label} name"), MAX_NAME)?;
    if has_edge_space(&name) {
        return Err(format!("{label} name has surrounding whitespace, which an accessible name never carries, so it would match nothing"));
    }
    let mut out = vec![("role".to_string(), role.clone()), ("name".to_string(), Value::Str(name))];
    if let Some(nth) = get("nth") {
        let ok = matches!(nth, Value::Int(n) if (0..=MAX_NTH).contains(n));
        if !ok {
            let shown = match nth {
                Value::Bool(_) | Value::Int(_) | Value::BigInt(_) | Value::Float(_) => repr_or_big(nth),
                other => str_repr(type_name(other)),
            };
            return Err(format!("{label} nth must be a whole number from 0 to {MAX_NTH}, got {shown}"));
        }
        out.push(("nth".to_string(), nth.clone()));
    }
    if loose {
        match get("name_mode") {
            Some(mode) if !matches!(mode, Value::Null) => {
                if let Some(bad) = locators::problem(&locators::locator(&role, raw_name, Some(mode))) {
                    return Err(format!("{label}: {bad}"));
                }
                if mode != &Value::Str(locators::DEFAULT_MODE.to_string()) {
                    out.push(("name_mode".to_string(), mode.clone()));
                }
            }
            _ => {
                if let Some(bad) = locators::problem(&locators::locator(&role, raw_name, None)) {
                    return Err(format!("{label}: {bad}"));
                }
            }
        }
    }
    Ok(Value::Dict(out))
}
