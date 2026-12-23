//! `locators.problem` and what it reads: the one validator every door runs on a locator before a browser is touched (P7-31). Only the
//! half a document needs is here (the judgement of a locator's `name_mode`, role list and pattern); resolving one against a page is
//! the browser crates' and is not in this crate.

use iris_session::shipped::READABLE_ROLES;
use iris_verdict::Value;

use crate::pyrepr::{plen, printable, repr_or_big, type_name};
use crate::unicode::{cps_of, fold, lstrip, rstrip, string_of};

/// `LOCATOR_KEYS`.
pub const LOCATOR_KEYS: &[&str] = &["role", "name", "nth", "name_mode"];
/// `NAME_MODES`.
pub const NAME_MODES: &[&str] = &["exact", "normalised", "prefix", "pattern"];
/// `DEFAULT_MODE`.
pub const DEFAULT_MODE: &str = "exact";
const MAX_PATTERN: usize = 64;
const MAX_ROLES: usize = 5;

/// `sorted(READABLE_ROLES)[:6]`, joined.
#[must_use]
pub fn first_roles() -> String {
    let mut sorted: Vec<&str> = READABLE_ROLES.to_vec();
    sorted.sort_unstable();
    sorted[..6].join(", ")
}

/// `ROLE_SHAPE.match(r)`: `[a-z][a-z0-9-]{0,63}\Z`.
fn role_shape(r: &str) -> bool {
    let b = r.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `canonical_role(raw)`: a role as a locator stores it. Anything that is not text or a list of text comes back unchanged.
#[must_use]
pub fn canonical_role(raw: &Value) -> Value {
    let parts: Vec<String> = match raw {
        Value::Str(s) => {
            if s.contains(',') {
                s.split(',').map(|p| py_strip(p).to_string()).collect()
            } else {
                vec![s.clone()]
            }
        }
        Value::List(items) if items.iter().all(|i| matches!(i, Value::Str(_))) => {
            items.iter().map(|i| py_strip(i.as_str().unwrap_or("")).to_string()).collect()
        }
        other => return other.clone(),
    };
    let mut seen: Vec<String> = Vec::new();
    for p in parts {
        if !seen.contains(&p) {
            seen.push(p);
        }
    }
    if seen.len() == 1 { Value::Str(seen.remove(0)) } else { Value::List(seen.into_iter().map(Value::Str).collect()) }
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(iris_verdict::pystr::is_space)
}

/// `roles_problem(roles)`: why this role LIST is not a usable any-of, or `None`.
#[must_use]
pub fn roles_problem(roles: &[Value]) -> Option<String> {
    if roles.is_empty() {
        return Some("a role list is empty: name at least one role, or a single role".to_string());
    }
    if roles.len() > MAX_ROLES {
        return Some(format!("a role list holds at most {MAX_ROLES} roles and this one holds {}", roles.len()));
    }
    for r in roles {
        let Value::Str(s) = r else {
            return Some(format!("every role in a list must be text (button, link ...), got {}", type_name(r)));
        };
        if !role_shape(s) {
            return Some(format!("{} is not an accessibility role: a role is lowercase letters, digits and hyphens", printable(s, Some(40))));
        }
    }
    if roles.len() > 1 {
        for r in roles {
            let s = r.as_str().unwrap_or("");
            if !READABLE_ROLES.contains(&s) {
                return Some(format!(
                    "{} is not a role iris reads, so it can match nothing in a role list; the roles are the actionable and landmark ones ({}, ...)",
                    printable(s, Some(40)),
                    first_roles()
                ));
            }
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Ch,
    Any,
    One,
}

/// `_compile(pattern)[1]`: why the pattern cannot be compiled, or `None`.
fn compile_problem(pattern: &str) -> Option<String> {
    let cps = cps_of(pattern);
    let mut items: Vec<Item> = Vec::new();
    let mut buf: Vec<u32> = Vec::new();
    let flush = |items: &mut Vec<Item>, buf: &mut Vec<u32>, first: bool, last: bool| {
        if !buf.is_empty() {
            let text = cps_of(&fold(&string_of(buf), false));
            let mut view: &[u32] = &text;
            if first {
                view = lstrip(view);
            }
            if last {
                view = rstrip(view);
            }
            items.extend(std::iter::repeat_n(Item::Ch, view.len()));
            buf.clear();
        }
    };
    let n = cps.len();
    let mut i = 0;
    while i < n {
        let ch = cps[i];
        if ch == u32::from(b'\\') {
            if i + 1 >= n || ![u32::from(b'*'), u32::from(b'?'), u32::from(b'\\')].contains(&cps[i + 1]) {
                let what = if i + 1 >= n { "nothing".to_string() } else { printable(&string_of(&[cps[i + 1]]), Some(4)) };
                return Some(format!("a backslash in a pattern escapes `*`, `?` or another backslash, and this one escapes {what}"));
            }
            buf.push(cps[i + 1]);
            i += 2;
        } else if ch == u32::from(b'*') || ch == u32::from(b'?') {
            let first = items.is_empty();
            flush(&mut items, &mut buf, first, false);
            if ch == u32::from(b'*') {
                if items.last() != Some(&Item::Any) {
                    items.push(Item::Any);
                }
            } else {
                items.push(Item::One);
            }
            i += 1;
        } else {
            buf.push(ch);
            i += 1;
        }
    }
    let first = items.is_empty();
    flush(&mut items, &mut buf, first, true);
    if !items.contains(&Item::Ch) {
        return Some(
            "a pattern needs at least one literal character: `*` and `?` alone match every name, which is no locator at all".to_string(),
        );
    }
    None
}

/// `pattern_problem(pattern)`: why this is not a pattern iris will match with, or `None`.
#[must_use]
pub fn pattern_problem(pattern: &Value) -> Option<String> {
    let Value::Str(p) = pattern else {
        return Some(format!("a pattern must be text, got {}", type_name(pattern)));
    };
    if crate::pyrepr::is_blank(p) {
        return Some("a pattern is empty, and an empty pattern matches nothing useful".to_string());
    }
    let n = plen(p);
    if n > MAX_PATTERN {
        return Some(format!("a pattern is at most {MAX_PATTERN} characters and this one is {n}"));
    }
    if printable(p, None) != *p {
        return Some("a pattern carries a control, line-break or bidi character; write the plain visible text".to_string());
    }
    compile_problem(p)
}

/// `locator(role, name, nth=None, name_mode)`: the dict `problem` reads.
#[must_use]
pub fn locator(role: &Value, name: &Value, name_mode: Option<&Value>) -> Value {
    let mut out = vec![("role".to_string(), role.clone()), ("name".to_string(), name.clone()), ("nth".to_string(), Value::Null)];
    match name_mode {
        Some(Value::Str(m)) if m != DEFAULT_MODE => out.push(("name_mode".to_string(), Value::Str(m.clone()))),
        Some(Value::Null) | None => {}
        Some(Value::Str(_)) => {}
        Some(other) => out.push(("name_mode".to_string(), other.clone())),
    }
    Value::Dict(out)
}

/// `problem(loc)`: why this locator cannot be resolved, or `None`.
#[must_use]
pub fn problem(loc: &Value) -> Option<String> {
    let Value::Dict(_) = loc else { return None };
    let mode = loc.get("name_mode");
    let mode_ok = |m: &Value| matches!(m, Value::Str(s) if NAME_MODES.contains(&s.as_str()));
    if let Some(m) = mode {
        if !matches!(m, Value::Null) && !mode_ok(m) {
            let shown = match m {
                Value::Str(s) => s.clone(),
                other => repr_or_big(other),
            };
            return Some(format!("name_mode {} is not one iris has; known: {}", printable(&shown, Some(40)), NAME_MODES.join(", ")));
        }
    }
    match loc.get("role") {
        Some(Value::List(items)) => {
            if let Some(bad) = roles_problem(items) {
                return Some(bad);
            }
        }
        Some(Value::Str(s)) if s.contains(',') => {
            return Some(
                "a role is one word; write several roles as a list (or `button,link` on the command line and over MCP), not as one string with a comma in it"
                    .to_string(),
            );
        }
        _ => {}
    }
    if let Some(Value::Str(m)) = mode {
        if matches!(m.as_str(), "normalised" | "prefix" | "pattern") {
            let name = loc.get("name").unwrap_or(&Value::Null);
            if m == "pattern" {
                if let Some(bad) = pattern_problem(name) {
                    return Some(bad);
                }
            } else {
                let has_content = matches!(name, Value::Str(s) if !fold(s, true).is_empty());
                if !has_content {
                    return Some(format!("a {m} name must be text with something in it: an empty one matches every name"));
                }
            }
        }
    }
    None
}
